#![cfg(unix)]

use std::{
    assert_matches, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use sentinel_git::{
    Base, Error, Merge, branches, file_at, file_at_merge, file_at_parent, overview,
};
use sentinel_protocol::source::{Access, Binding, Credential};

struct Repo {
    dir: tempfile::TempDir,
    path: PathBuf,
    first: String,
    second: String,
    tag_object: String,
    tag_commit: String,
    big: String,
}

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

fn repository() -> Repo {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("origin");
    fs::create_dir(&path).unwrap();
    git(&path, &["init", "-q", "--initial-branch=main"]);
    fs::write(path.join(".sentinel.yml"), "schema: 1 # first\n").unwrap();
    git(&path, &["add", "."]);
    git(&path, &["commit", "-qm", "one"]);
    let first = git(&path, &["rev-parse", "HEAD"]);
    git(&path, &["tag", "-a", "v1", "-m", "release one"]);
    let tag_object = git(&path, &["rev-parse", "refs/tags/v1"]);
    let tag_commit = git(&path, &["rev-parse", "refs/tags/v1^{commit}"]);
    fs::write(path.join(".sentinel.yml"), "schema: 1 # second\n").unwrap();
    git(&path, &["commit", "-qam", "two"]);
    let second = git(&path, &["rev-parse", "HEAD"]);
    fs::write(path.join("big.yml"), vec![b'x'; 2 * 1024 * 1024]).unwrap();
    git(&path, &["add", "big.yml"]);
    git(&path, &["commit", "-qm", "big"]);
    let big = git(&path, &["rev-parse", "HEAD"]);
    Repo {
        dir,
        path,
        first,
        second,
        tag_object,
        tag_commit,
        big,
    }
}

fn work(repo: &Repo, name: &str) -> PathBuf {
    let dir = repo.dir.path().join(format!("work-{name}"));
    fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn a_file_is_read_at_the_exact_revision_and_tags_are_peeled() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();

    let fetched = file_at(
        &work(&repo, "second"),
        remote,
        None,
        &repo.second,
        None,
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(fetched.commit, repo.second);
    assert_eq!(fetched.bytes, b"schema: 1 # second\n");
    assert_ne!(repo.first, repo.second, "the commits differ");

    let fetched = file_at(
        &work(&repo, "first"),
        remote,
        None,
        &repo.first,
        None,
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(fetched.commit, repo.first);
    assert_eq!(fetched.bytes, b"schema: 1 # first\n");

    let fetched = file_at(
        &work(&repo, "tag"),
        remote,
        None,
        &repo.tag_object,
        None,
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(fetched.commit, repo.tag_commit);
    assert_eq!(fetched.bytes, b"schema: 1 # first\n");
}

#[test]
fn missing_oversized_and_unsafe_inputs_are_refused_explicitly() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    let timeout = Duration::from_secs(30);

    assert_matches!(
        file_at(
            &work(&repo, "missing"),
            remote,
            None,
            &repo.second,
            None,
            "ci/.sentinel.yml",
            4096,
            timeout
        ),
        Err(Error::Missing)
    );
    assert_matches!(
        file_at(
            &work(&repo, "big"),
            remote,
            None,
            &repo.big,
            None,
            "big.yml",
            4096,
            timeout
        ),
        Err(Error::TooLarge(_))
    );
    for (index, path) in [
        "",
        "/etc/passwd",
        "../secret",
        "a/../../b",
        "a//b",
        "x:y",
        "a/./b",
    ]
    .into_iter()
    .enumerate()
    {
        assert_matches!(
            file_at(
                &work(&repo, &format!("path-{index}")),
                remote,
                None,
                &repo.second,
                None,
                path,
                4096,
                timeout
            ),
            Err(Error::Preparation(_)),
            "{path:?}"
        );
    }
    assert_matches!(
        file_at(
            &work(&repo, "sha"),
            remote,
            None,
            "main",
            None,
            ".sentinel.yml",
            4096,
            timeout
        ),
        Err(Error::Preparation(_))
    );
    assert_matches!(
        file_at(
            &work(&repo, "remote"),
            "-oProxyCommand=true",
            None,
            &repo.second,
            None,
            ".sentinel.yml",
            4096,
            timeout
        ),
        Err(Error::Preparation(_))
    );
}

#[test]
fn a_merge_ref_is_read_only_when_it_names_the_delivered_head() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    let timeout = Duration::from_secs(30);
    git(&repo.path, &["checkout", "-qb", "feature", &repo.second]);
    fs::write(repo.path.join("feature.txt"), "the head's change\n").unwrap();
    git(&repo.path, &["add", "feature.txt"]);
    git(&repo.path, &["commit", "-qm", "head"]);
    let head = git(&repo.path, &["rev-parse", "HEAD"]);
    git(&repo.path, &["checkout", "-q", "main"]);
    git(
        &repo.path,
        &["merge", "-q", "--no-ff", "-m", "test merge", "feature"],
    );
    let merge = git(&repo.path, &["rev-parse", "HEAD"]);
    git(&repo.path, &["update-ref", "refs/pull/7/merge", &merge]);

    let merged = work(&repo, "merge");
    let fetched = file_at_merge(
        &merged,
        remote,
        None,
        Merge {
            r#ref: "refs/pull/7/merge",
            head: &head,
            base: None,
        },
        "feature.txt",
        64 * 1024,
        timeout,
    )
    .unwrap();
    assert_eq!(fetched.commit, merge);
    assert_eq!(fetched.bytes, b"the head's change\n");

    // The branch it was merged into, from the directory the merge was read into.
    let of_base =
        |file: &str| file_at_parent(&merged, remote, None, &merge, file, 64 * 1024, timeout);
    let base_tip = git(&repo.path, &["rev-parse", "main^1"]);
    assert_eq!(of_base(".sentinel.yml").unwrap().commit, base_tip);
    assert_matches!(of_base("feature.txt"), Err(Error::Missing));

    // The first parent is what it was merged into, and a new base branch leaves the old merge there for a while.
    let into = |name: &str, branch: &str, sha: &str| {
        file_at_merge(
            &work(&repo, name),
            remote,
            None,
            Merge {
                r#ref: "refs/pull/7/merge",
                head: &head,
                base: Some(Base {
                    r#ref: &format!("refs/heads/{branch}"),
                    sha,
                }),
            },
            "feature.txt",
            64 * 1024,
            timeout,
        )
    };
    let base = git(&repo.path, &["rev-parse", "main^1"]);
    let before = git(&repo.path, &["rev-parse", "main^1^"]);
    // `lower` is the branch it was merged into and `trunk` the one that branch is stacked on.
    git(&repo.path, &["branch", "lower", &base]);
    git(&repo.path, &["branch", "trunk", &before]);
    assert_eq!(into("its-base", "trunk", &base).unwrap().commit, merge);
    assert_eq!(
        into("base-moved-after-the-event", "lower", &before)
            .unwrap()
            .commit,
        merge
    );
    for (name, branch, sha) in [
        ("old-merge-of-a-stack", "trunk", &*before),
        ("other-base", "trunk", &*"d".repeat(40)),
        ("head-as-base", "feature", &*head),
        ("no-such-branch", "gone", &*before),
    ] {
        assert!(
            matches!(into(name, branch, sha), Err(Error::Merge)),
            "{name}"
        );
    }

    // A merge ref must name the delivered head: it may still hold a merge computed for an older head.
    assert_matches!(
        file_at_merge(
            &work(&repo, "stale"),
            remote,
            None,
            Merge {
                r#ref: "refs/pull/7/merge",
                head: &repo.second,
                base: None,
            },
            ".sentinel.yml",
            64 * 1024,
            timeout,
        ),
        Err(Error::Merge)
    );
    assert_matches!(
        file_at_merge(
            &work(&repo, "absent"),
            remote,
            None,
            Merge {
                r#ref: "refs/pull/9/merge",
                head: &head,
                base: None,
            },
            ".sentinel.yml",
            64 * 1024,
            timeout,
        ),
        Err(Error::Merge)
    );
    for (index, (merge_ref, head_sha)) in [("pull/7/merge", &*head), ("refs/pull/7/merge", "main")]
        .into_iter()
        .enumerate()
    {
        assert_matches!(
            file_at_merge(
                &work(&repo, &format!("unsafe-{index}")),
                remote,
                None,
                Merge {
                    r#ref: merge_ref,
                    head: head_sha,
                    base: None,
                },
                ".sentinel.yml",
                64 * 1024,
                timeout,
            ),
            Err(Error::Preparation(_))
        );
    }
}

#[test]
fn a_source_access_must_match_the_remote_it_is_used_for() {
    let repo = repository();
    let remote = repo.path.to_str().unwrap();
    let mut access = Access {
        binding: Binding {
            remote: "https://git.example:8443/team/repo.git".into(),
            allowed_refs: vec!["refs/heads/main".into()],
            pipeline_path: ".sentinel.yml".into(),
            trust: String::new(),
        },
        version: 1,
        expires_ms: sentinel_core::UnixMillis::now().0 + 60_000,
        credential: Credential::Public,
    };
    assert_matches!(
        file_at(
            &work(&repo, "access"),
            remote,
            Some(&access),
            &repo.second,
            None,
            ".sentinel.yml",
            4096,
            Duration::from_secs(30)
        ),
        Err(Error::Preparation(_))
    );
    access.binding.remote = remote.to_owned();
    access.expires_ms = sentinel_core::UnixMillis::now().0 - 1;
    assert_matches!(
        file_at(
            &work(&repo, "expired"),
            remote,
            Some(&access),
            &repo.second,
            None,
            ".sentinel.yml",
            4096,
            Duration::from_secs(30)
        ),
        Err(Error::Preparation(_))
    );
}

#[test]
fn a_filtering_server_sends_only_the_pipeline_blob() {
    let repo = repository();
    git(&repo.path, &["config", "uploadpack.allowFilter", "true"]);
    git(
        &repo.path,
        &["config", "uploadpack.allowAnySHA1InWant", "true"],
    );
    let big_blob = git(&repo.path, &["rev-parse", &format!("{}:big.yml", repo.big)]);
    let dir = work(&repo, "filtered");
    let fetched = file_at(
        &dir,
        repo.path.to_str().unwrap(),
        None,
        &repo.big,
        None,
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(fetched.commit, repo.big);
    assert_eq!(fetched.bytes, b"schema: 1 # second\n");
    let absent = Command::new("git")
        .args(["cat-file", "-e", &big_blob])
        .current_dir(&dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        // The work repository is a partial clone: asking must not fetch.
        .env("GIT_NO_LAZY_FETCH", "1")
        .status()
        .unwrap();
    assert!(!absent.success(), "the 2 MiB blob was never fetched");
}

#[test]
fn a_filtering_server_sends_only_the_pipeline_blob_of_a_merge_ref() {
    let repo = repository();
    git(&repo.path, &["config", "uploadpack.allowFilter", "true"]);
    git(
        &repo.path,
        &["config", "uploadpack.allowAnySHA1InWant", "true"],
    );
    git(&repo.path, &["checkout", "-qb", "feature", &repo.second]);
    fs::write(repo.path.join("feature.txt"), "the head's change\n").unwrap();
    git(&repo.path, &["add", "feature.txt"]);
    git(&repo.path, &["commit", "-qm", "head"]);
    let head = git(&repo.path, &["rev-parse", "HEAD"]);
    git(&repo.path, &["checkout", "-q", "main"]);
    git(
        &repo.path,
        &["merge", "-q", "--no-ff", "-m", "test merge", "feature"],
    );
    let merge = git(&repo.path, &["rev-parse", "HEAD"]);
    git(&repo.path, &["update-ref", "refs/pull/7/merge", &merge]);
    let big_blob = git(&repo.path, &["rev-parse", &format!("{merge}:big.yml")]);
    let dir = work(&repo, "merge-filtered");
    let fetched = file_at_merge(
        &dir,
        repo.path.to_str().unwrap(),
        None,
        Merge {
            r#ref: "refs/pull/7/merge",
            head: &head,
            base: None,
        },
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(fetched.commit, merge);
    assert_eq!(fetched.bytes, b"schema: 1 # second\n");
    let absent = Command::new("git")
        .args(["cat-file", "-e", &big_blob])
        .current_dir(&dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "1")
        .status()
        .unwrap();
    assert!(!absent.success(), "the 2 MiB blob was never fetched");
}

#[test]
fn a_repository_whose_path_git_would_quote_is_read() {
    let repo = repository();
    let odd = repo.dir.path().join("a \"b\" \\ #c;d");
    fs::rename(&repo.path, &odd).unwrap();
    let fetched = file_at(
        &work(&repo, "odd"),
        odd.to_str().unwrap(),
        None,
        &repo.second,
        None,
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(fetched.bytes, b"schema: 1 # second\n");
    let planted = format!("{}\n[core]\n\tsshCommand = true", odd.display());
    let refused = file_at(
        &work(&repo, "planted"),
        &planted,
        None,
        &repo.second,
        None,
        ".sentinel.yml",
        64 * 1024,
        Duration::from_secs(30),
    );
    assert_matches!(refused, Err(Error::Preparation(_)));
}

#[test]
fn the_default_branch_is_shown_with_its_pipeline_and_the_names_beside_it() {
    let repo = repository();
    let look = |name: &str, path: &str, limit: usize| {
        let dir = work(&repo, name);
        let remote = repo.path.to_str().unwrap();
        overview(&dir, remote, None, path, limit, Duration::from_secs(30))
    };
    let found = look("there", ".sentinel.yml", 1024).unwrap().unwrap();
    assert_eq!(found.branch.as_deref(), Some("main"));
    assert_eq!(found.commit, repo.big);
    assert_eq!(found.file.as_deref(), Some(&b"schema: 1 # second\n"[..]));
    assert_eq!(found.root, [".sentinel.yml", "big.yml"]);

    let found = look("absent", "ci/pipeline.yml", 1024).unwrap().unwrap();
    assert_eq!((found.file, found.root.len()), (None, 2));
    assert_matches!(look("large", "big.yml", 1024), Err(Error::TooLarge(_)));

    git(&repo.path, &["checkout", "-qb", "trunk/next"]);
    let found = look("other", ".sentinel.yml", 1024).unwrap().unwrap();
    assert_eq!(found.branch.as_deref(), Some("trunk/next"));

    let empty = repo.dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    git(&empty, &["init", "-q", "--initial-branch=main"]);
    let dir = work(&repo, "none");
    let remote = empty.to_str().unwrap();
    let found = overview(&dir, remote, None, "x", 1, Duration::from_secs(30));
    assert_matches!(found, Ok(None));
}

#[test]
fn every_branch_is_listed_with_its_tip_and_the_default_one_is_named() {
    let repo = repository();
    git(&repo.path, &["branch", "release/2.x", &repo.second]);
    let look = |name: &str, remote: &std::path::Path| {
        let dir = work(&repo, name);
        branches(
            &dir,
            remote.to_str().unwrap(),
            None,
            Duration::from_secs(30),
        )
        .unwrap()
    };
    let found = look("listed", &repo.path);
    assert_eq!(found.default.as_deref(), Some("main"));
    assert_eq!(
        found.tips,
        [
            ("main".to_owned(), repo.big.clone()),
            ("release/2.x".to_owned(), repo.second.clone()),
        ]
    );
    let empty = repo.dir.path().join("bare");
    fs::create_dir(&empty).unwrap();
    git(&empty, &["init", "-q", "--initial-branch=main"]);
    assert!(look("nothing", &empty).tips.is_empty());
}

#[test]
fn a_link_is_never_followed_inside_the_repository_or_out_of_it() {
    use std::os::unix::fs::symlink;
    let repo = repository();
    fs::create_dir(repo.path.join("src")).unwrap();
    fs::write(repo.path.join("src/kept.rs"), "kept\n").unwrap();
    symlink("/etc", repo.path.join("host")).unwrap();
    symlink("src", repo.path.join("inside")).unwrap();
    symlink("/etc/passwd", repo.path.join("passwd")).unwrap();
    git(&repo.path, &["add", "."]);
    git(&repo.path, &["commit", "-qm", "links"]);
    let commit = git(&repo.path, &["rev-parse", "HEAD"]);
    let read = |name: &str, path: &str| {
        file_at(
            &work(&repo, name),
            repo.path.to_str().unwrap(),
            None,
            &commit,
            None,
            path,
            64 * 1024,
            Duration::from_secs(30),
        )
    };
    assert_eq!(read("file", "src/kept.rs").unwrap().bytes, b"kept\n");
    for (name, path) in [("host", "host/passwd"), ("inside", "inside/kept.rs")] {
        assert_matches!(read(name, path), Err(Error::Missing), "{path}");
    }
    // The link itself is a file whose text is where it points.
    assert_eq!(read("link", "passwd").unwrap().bytes, b"/etc/passwd");
}
