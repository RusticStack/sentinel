//! A server as `sshd` and `git init --bare` make it: `GIT_PROTOCOL` is not accepted, so Git speaks protocol version 0
//! and gets only what a ref names.
#![cfg(unix)]

use std::{assert_matches, fs, io::Read, path::Path, time::Duration};

use sentinel_core::{RepoId, UnixMillis};
use sentinel_git::{
    Cause, Error, checkout_authorized_at, fetch_limit_scope, file_at, mirror::Mirrors,
};
use sentinel_pipeline::PinnedSource;
use sentinel_protocol::source::{Access, Binding, Credential};
use support::{git, git_ok, work};

#[path = "support/sshd.rs"]
mod sshd;
mod support;

const BUDGET: Duration = Duration::from_secs(60);
const MAIN: &str = "refs/heads/main";
const TAG: &str = "refs/tags/v1";

fn serve() -> (sshd::Sshd, Access) {
    let server = sshd::serve(None);
    let access = Access {
        binding: Binding {
            remote: format!("{}{}/origin.git", server.address, server.root.display()),
            allowed_refs: vec![MAIN.into(), TAG.into()],
            pipeline_path: ".sentinel.yml".into(),
            trust: server.trust.clone(),
        },
        version: 1,
        expires_ms: UnixMillis::now().0 + 600_000,
        credential: Credential::Ssh {
            private_key: server.private_key.clone(),
        },
    };
    (server, access)
}

#[test]
#[ignore = "needs sshd"]
fn a_plain_ssh_server_gives_a_commit_that_is_no_tip() {
    let (server, access) = serve();
    let root = &*server.root;
    let remote = &*access.binding.remote;
    let origin = root.join("origin");
    fs::create_dir(&origin).unwrap();
    git(&origin, &["init", "-q", "--initial-branch=main"]);
    let commit = |text: &str| {
        fs::write(origin.join(".sentinel.yml"), text).unwrap();
        git(&origin, &["add", "."]);
        git(&origin, &["commit", "-qm", text]);
        git(&origin, &["rev-parse", "HEAD"])
    };
    let first = commit("first");
    let tagged = commit("tagged");
    git(&origin, &["tag", "-a", "v1", "-m", "v1"]);
    let passed = commit("passed");
    commit("newest");
    git(root, &["clone", "-q", "--bare", "origin", "origin.git"]);
    let gone = commit("gone");
    let bare = root.join("origin.git");
    git(&origin, &["push", "-q", bare.to_str().unwrap(), "main"]);
    git(&origin, &["reset", "-q", "--hard", "HEAD~1"]);
    git(&origin, &["push", "-qf", bare.to_str().unwrap(), "main"]);

    let read = |name: &str, sha: &str, ref_name: Option<&str>| {
        let dir = work(root, name);
        file_at(
            &dir,
            remote,
            Some(&access),
            sha,
            ref_name,
            ".sentinel.yml",
            4096,
            BUDGET,
        )
    };
    for (name, sha, ref_name, text) in [
        ("tag", &tagged, Some(TAG), "tagged"),
        ("passed", &passed, Some(MAIN), "passed"),
    ] {
        let found = read(name, sha, ref_name).unwrap();
        assert_eq!((&found.commit, &*found.bytes), (sha, text.as_bytes()));
    }
    let refused = read("gone", &gone, Some(MAIN)).unwrap_err();
    assert_matches!(
        refused,
        Error::Remote {
            cause: Cause::NotOnRef,
            ..
        }
    );
    assert!(refused.to_string().contains("no longer on refs/heads/main"));
    let refused = read("ref-gone", &gone, Some("refs/heads/other")).unwrap_err();
    assert_matches!(
        refused,
        Error::Remote {
            cause: Cause::NotOnRef,
            ..
        }
    );
    // Every branch and tag is no price for one file.
    let refused = read("no-ref", &first, None).unwrap_err();
    assert_matches!(
        refused,
        Error::Remote {
            cause: Cause::Unadvertised,
            ..
        }
    );
    assert!(refused.to_string().contains("AcceptEnv GIT_PROTOCOL"));
    assert_eq!(packs(&root.join("no-ref")), 0);

    let mirrors = Mirrors::open(&root.join("mirrors")).unwrap();
    for (name, sha, ref_name, depth, past) in [
        ("tag", &tagged, Some(TAG), Some(1), "1"),
        ("passed", &passed, Some(MAIN), Some(2), "3"),
        ("no-ref", &first, None, None, "1"),
    ] {
        let source = PinnedSource::new(remote, sha, ref_name).unwrap();
        let dir = work(root, &format!("direct-{name}"));
        let checkout = checkout_authorized_at(&dir, &source, &access, depth, BUDGET).unwrap();
        assert_eq!(&checkout.sha, sha);
        // Never less of the past than was asked for.
        assert_eq!(git(&dir, &["rev-list", "--count", "HEAD"]), past);
        assert_eq!(
            git_ok(&dir, &["show-ref"]),
            ref_name.is_none(),
            "a job gets no refs beside its own"
        );

        let dir = work(root, &format!("mirror-{name}"));
        let repo = RepoId::new();
        let checkout = mirrors
            .checkout_authorized(&dir, &repo, &source, &access, name, BUDGET)
            .unwrap();
        assert_eq!(&checkout.sha, sha);
    }

    // The mirror of a repository follows a branch that makes room for one below its name.
    let repo = RepoId::new();
    for (round, branch) in ["topic", "topic/one"].into_iter().enumerate() {
        git(
            &origin,
            &[
                "push",
                "-q",
                "../origin.git",
                &format!("main:refs/heads/{branch}"),
            ],
        );
        let sha = [&first, &passed][round];
        let source = PinnedSource::new(remote, sha, None).unwrap();
        let name = format!("round-{round}");
        let dir = work(root, &name);
        mirrors
            .checkout_authorized(&dir, &repo, &source, &access, &name, BUDGET)
            .unwrap();
        git(
            &bare,
            &["update-ref", "-d", &format!("refs/heads/{branch}")],
        );
    }
}

fn packs(work: &Path) -> u64 {
    fs::read_dir(work.join(".git/objects/pack")).map_or(0, |entries| {
        entries.map(|e| e.unwrap().metadata().unwrap().len()).sum()
    })
}

#[test]
#[ignore = "needs sshd"]
fn a_repository_gets_no_more_of_the_disk_than_one_commit_may_take() {
    const LIMIT: u64 = 4 << 20;
    let (server, access) = serve();
    let root = &*server.root;
    let origin = root.join("origin");
    fs::create_dir(&origin).unwrap();
    git(&origin, &["init", "-q", "--initial-branch=main"]);
    let commit = |text: &str, large: Option<usize>| {
        fs::write(origin.join(".sentinel.yml"), text).unwrap();
        match large {
            Some(bytes) => {
                let mut noise = vec![0; bytes];
                fs::File::open("/dev/urandom")
                    .unwrap()
                    .read_exact(&mut noise)
                    .unwrap();
                fs::write(origin.join("large"), noise).unwrap();
            }
            None => drop(fs::remove_file(origin.join("large"))),
        }
        git(&origin, &["add", "-A"]);
        git(&origin, &["commit", "-qm", text]);
        git(&origin, &["rev-parse", "HEAD"])
    };
    commit("large", Some(8 << 20));
    let passed = commit("passed", None);
    let newest = commit("newest", None);
    git(root, &["clone", "-q", "--bare", "origin", "origin.git"]);
    let read = |name: &str, sha: &str| {
        let dir = work(root, name);
        let found = fetch_limit_scope(LIMIT, || {
            file_at(
                &dir,
                &access.binding.remote,
                Some(&access),
                sha,
                Some(MAIN),
                ".sentinel.yml",
                4096,
                BUDGET,
            )
        });
        (found, packs(&dir))
    };
    let (found, held) = read("newest", &newest);
    assert_eq!(found.unwrap().bytes, b"newest");
    assert!(held < 1 << 20, "{held}");

    // Its file is small, and the history that has to come with it is not.
    let (found, held) = read("passed", &passed);
    assert_matches!(found, Err(Error::FetchLimit(LIMIT)));
    assert!(held <= LIMIT, "{held}");

    // The server leaves nothing out of the newest commit either: it does not know how.
    let newest = commit("large again", Some(8 << 20));
    let bare = root.join("origin.git");
    git(&origin, &["push", "-q", bare.to_str().unwrap(), "main"]);
    let (found, held) = read("tip", &newest);
    assert_matches!(found, Err(Error::FetchLimit(LIMIT)));
    assert!(held <= LIMIT, "{held}");
}

/// The workspace's own configuration stands for the server here, so that this runs without one.
#[test]
fn a_commit_that_is_no_tip_is_checked_out_over_protocol_version_0() {
    let temp = tempfile::tempdir().unwrap();
    let repo = support::repository(temp.path());
    for (name, ref_name) in [("ref", Some(MAIN)), ("no-ref", None)] {
        let dir = work(temp.path(), name);
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "protocol.version", "0"]);
        let source = support::source(&repo, &repo.first, ref_name);
        let checkout = sentinel_git::checkout(&dir, &source, None, BUDGET).unwrap();
        assert_eq!(checkout.sha, repo.first);
    }
}
