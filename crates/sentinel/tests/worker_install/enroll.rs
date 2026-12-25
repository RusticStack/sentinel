//! `sentinel worker enroll`: a worker without a service enrolls against a real controller, and a machine whose
//! enrollment fails is as it was.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use crate::controller::deploy;

fn enroll(root: &Path, url: &str, stdin: &str, extra: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(["worker", "enroll", "--controller-url", url])
        .arg("--config")
        .arg(root.join("worker.toml"))
        .arg("--data-dir")
        .arg(root.join("data"))
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A run that refuses early closes its input.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn files(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = [root.to_owned(), root.join("data")]
        .iter()
        .flat_map(|dir| fs::read_dir(dir).into_iter().flatten().flatten())
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn an_enrollment_writes_an_identity_and_a_configuration_without_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let d = deploy(dir.path(), b"archive", None);
    let host = tempfile::tempdir().unwrap();
    let secret = d.secret();
    let done = enroll(
        host.path(),
        &d.url,
        &format!("{secret}\n"),
        &["--name", "box"],
    );
    assert!(done.status.success(), "{}", said(&done));
    assert!(!said(&done).contains(&secret[5..]));
    assert_eq!(d.workers().len(), 1);
    let (id, name) = d.workers().remove(0);
    assert_eq!(name, "box");
    assert_eq!(
        files(host.path()),
        ["worker.crt", "worker.id", "worker.key", "worker.toml"]
    );
    for name in ["worker.crt", "worker.key", "worker.id"] {
        let bytes = fs::read(host.path().join("data").join(name)).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(&secret[5..]),
            "{name}"
        );
    }
    let stored = fs::read_to_string(host.path().join("data/worker.id")).unwrap();
    assert_eq!(stored.trim(), id.to_string());
    let check = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(["worker", "--check", "--config"])
        .arg(host.path().join("worker.toml"))
        .output()
        .unwrap();
    assert!(check.status.success(), "{}", said(&check));
    let link = d.controller.local_addr().to_string();
    assert!(said(&check).contains(&link), "{}", said(&check));

    // This machine is enrolled now: a second secret is not spent on it.
    let second = d.secret();
    let again = enroll(host.path(), &d.url, &second, &[]);
    assert_eq!(again.status.code(), Some(2), "{}", said(&again));
    assert!(d.unspent(&second));
}

#[test]
fn a_failed_enrollment_leaves_no_identity_and_an_unreachable_link_spends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let d = deploy(dir.path(), b"archive", None);
    let host = tempfile::tempdir().unwrap();
    let spent = d.secret();
    let other = tempfile::tempdir().unwrap();
    assert!(enroll(other.path(), &d.url, &spent, &[]).status.success());
    let refused = enroll(host.path(), &d.url, &spent, &[]);
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("already used"),
        "{}",
        said(&refused)
    );
    assert_eq!(files(host.path()), Vec::<String>::new());

    // Another service on the port, and none at all.
    let imposter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = imposter.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for socket in imposter.incoming().flatten() {
            let _ = (&socket).write_all(b"SSH-2.0-other\r\n");
        }
    });
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = free.local_addr().unwrap().to_string();
    drop(free);
    for (address, reason) in [
        (taken.as_str(), "it is not this controller"),
        (closed.as_str(), "Open TCP"),
        ("10.255.255.1:1", "only on a private network"),
        ("no-such-host.invalid:7443", "cannot resolve"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let d = deploy(dir.path(), b"archive", Some(address));
        let secret = d.secret();
        let refused = enroll(host.path(), &d.url, &secret, &[]);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{address}: {}",
            said(&refused)
        );
        assert!(
            said(&refused).contains(reason),
            "{address}: {}",
            said(&refused)
        );
        assert!(d.unspent(&secret), "{address}");
        assert_eq!(files(host.path()), Vec::<String>::new());
    }
}

#[test]
fn bad_input_is_refused_and_never_echoed() {
    let host = tempfile::tempdir().unwrap();
    let secret = format!("sntl_{}", "ab".repeat(32));
    for (url, stdin, extra) in [
        ("http://ci.example.com", secret.as_str(), vec![]),
        ("https://user:pw@ci.example.com", secret.as_str(), vec![]),
        ("https://ci.example.com", "sntl_short", vec![]),
        ("https://ci.example.com", "", vec![]),
        (
            "https://ci.example.com",
            secret.as_str(),
            vec!["--secret", secret.as_str()],
        ),
    ] {
        let refused = enroll(host.path(), url, stdin, &extra);
        assert_eq!(refused.status.code(), Some(2), "{url}: {}", said(&refused));
        assert!(!said(&refused).contains(&secret[5..]), "{url}");
        assert!(!said(&refused).contains("sntl_short"), "{url}");
        assert_eq!(files(host.path()), Vec::<String>::new());
    }
}
