//! A machine to install something on: a throw-away container. Its service manager is a stand-in, since a container has
//! none; accounts and files are the real thing.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
};

/// The tested program runs in it, so its C library must not be older than the build machine's.
pub const BASE: &str = "docker.io/library/ubuntu:24.04";

/// As a worker calls it: without the option Podman takes the store away from the containers that a worker's tests start
/// beside these.
fn command() -> Command {
    let mut podman = Command::new("podman");
    podman.arg("--transient-store");
    podman
}

pub fn podman(args: &[&str]) -> Said {
    said(command().args(args))
}

pub struct Said {
    pub code: Option<i32>,
    pub text: String,
}

pub fn said(command: &mut Command) -> Said {
    let output = command.stdin(Stdio::null()).output().unwrap();
    Said {
        code: output.status.code(),
        text: format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Builds an image from a Containerfile and the scripts it copies.
pub fn image(tag: &str, containerfile: &str, scripts: &[(&str, &str)]) -> String {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in scripts {
        fs::write(dir.path().join(name), text).unwrap();
    }
    fs::write(dir.path().join("Containerfile"), containerfile).unwrap();
    let tag = format!("localhost/{tag}");
    let built = podman(&[
        "build",
        "--quiet",
        "--tag",
        &tag,
        &dir.path().display().to_string(),
    ]);
    assert_eq!(built.code, Some(0), "{}", built.text);
    tag
}

pub struct Machine {
    pub id: String,
}

impl Machine {
    pub fn start(image: &str, network: &str) -> Machine {
        let run = command()
            .args(["run", "--detach", network, image, "sleep", "3600"])
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        Machine {
            id: String::from_utf8(run.stdout).unwrap().trim().to_owned(),
        }
    }

    pub fn sh(&self, script: &str) -> Said {
        said(command().args(["exec", &self.id, "sh", "-c", script]))
    }

    pub fn ok(&self, script: &str) -> String {
        let said = self.sh(script);
        assert_eq!(said.code, Some(0), "{script}: {}", said.text);
        said.text
    }

    pub fn write(&self, path: &str, text: &str) {
        let mut child = command()
            .args(["exec", "--interactive", &self.id, "tee", path])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
        drop(stdin);
        assert!(child.wait().unwrap().success());
    }

    /// What an administrator may care about: every file outside the pseudo file systems, and the account databases.
    pub fn state(&self) -> String {
        self.ok(
            "find / -xdev \\( -path /proc -o -path /sys -o -path /dev -o -path /stub -o -path /tmp \\) -prune -o -print | sort; \
             cat /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/subuid /etc/subgid",
        )
    }

    /// Nothing at `paths`, and everything else as it was `before`.
    pub fn assert_clean(&self, before: &str, paths: &[&str]) {
        for path in paths {
            assert_eq!(self.sh(&format!("ls -d {path}")).code, Some(2), "{path}");
        }
        let after = self.state();
        // The account tools keep a backup of each file they change.
        let changed: Vec<&str> = after
            .lines()
            .filter(|line| !before.lines().any(|had| had == *line))
            .filter(|line| !matches!(*line, "/etc/subuid-" | "/etc/subgid-" | "/run/user"))
            .collect();
        assert!(changed.is_empty(), "{changed:?}");
        let lost: Vec<&str> = before
            .lines()
            .filter(|line| !after.lines().any(|has| has == *line))
            .collect();
        assert!(lost.is_empty(), "{lost:?}");
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        podman(&["rm", "--force", "--time=0", &self.id]);
    }
}

/// The tested program without its debug information.
pub fn program() -> &'static Path {
    static STRIPPED: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    let (_, path) = STRIPPED.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentinel");
        let stripped = Command::new("strip")
            .args(["-o"])
            .args([path.as_path(), Path::new(env!("CARGO_BIN_EXE_sentinel"))])
            .status();
        assert!(stripped.is_ok_and(|status| status.success()));
        (dir, path)
    });
    path
}

/// Puts the tested program at `to`. `mark` tells one release from another: bytes behind an executable change its digest
/// and not what it does.
pub fn copy_program(to: &Path, mark: &str) {
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    fs::copy(program(), to).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(to)
        .unwrap()
        .write_all(mark.as_bytes())
        .unwrap();
}
