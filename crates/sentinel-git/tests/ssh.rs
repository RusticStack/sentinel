//! A server as `sshd` and `git init --bare` make it: `GIT_PROTOCOL` is not accepted, so Git speaks protocol version 0
//! and gets only what a ref names.
#![cfg(unix)]

use std::{
    assert_matches, fs,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

use sentinel_core::{RepoId, UnixMillis};
use sentinel_git::{Cause, Error, checkout_authorized_at, file_at, mirror::Mirrors};
use sentinel_pipeline::PinnedSource;
use sentinel_protocol::source::{Access, Binding, Credential};
use support::{git, git_ok, work};

mod support;

const BUDGET: Duration = Duration::from_secs(60);
const MAIN: &str = "refs/heads/main";
const TAG: &str = "refs/tags/v1";

struct Server {
    child: Child,
    root: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn keygen(path: &Path) -> String {
    let status = Command::new("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
    fs::read_to_string(path.with_extension("pub")).unwrap()
}

/// Serves what is below its root to the account that runs the test.
fn serve() -> (Server, Access) {
    let sshd = std::env::var("SENTINEL_TEST_SSHD").unwrap_or_else(|_| "/usr/sbin/sshd".to_owned());
    // The source policy refuses hidden directories, which the usual temporary ones are.
    let root = PathBuf::from(format!("/tmp/sentinel-git-ssh-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let id = Command::new("id").arg("-un").output().unwrap().stdout;
    let user = String::from_utf8(id).unwrap().trim().to_owned();
    let (host, client) = (root.join("host"), root.join("client"));
    let host_key = keygen(&host);
    fs::write(root.join("authorized"), keygen(&client)).unwrap();
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = root.join("sshd_config");
    fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile none\nUsePAM no\n\
             StrictModes no\nPasswordAuthentication no\nAuthorizedKeysFile {}\n",
            host.display(),
            root.join("authorized").display()
        ),
    )
    .unwrap();
    let child = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(&config)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server = Server { child, root };
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let access = Access {
        binding: Binding {
            remote: format!(
                "ssh://{user}@127.0.0.1:{port}{}/origin.git",
                server.root.display()
            ),
            allowed_refs: vec![MAIN.into(), TAG.into()],
            pipeline_path: ".sentinel.yml".into(),
            trust: format!("127.0.0.1 {host_key}"),
        },
        version: 1,
        expires_ms: UnixMillis::now().0 + 600_000,
        credential: Credential::Ssh {
            private_key: fs::read_to_string(&client).unwrap(),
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
        ("no-ref", &first, None, "first"),
    ] {
        let found = read(name, sha, ref_name).unwrap();
        assert_eq!((&found.commit, &*found.bytes), (sha, text.as_bytes()));
    }
    assert_matches!(
        read("gone", &gone, Some(MAIN)),
        Err(Error::Remote {
            cause: Cause::Unadvertised,
            ..
        })
    );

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
