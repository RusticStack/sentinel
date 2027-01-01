//! `sentinel admin` beside a running controller: the controller carries the commands out, so nothing has to be stopped.

#![cfg(all(target_os = "linux", feature = "server"))]

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixDatagram, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";

struct Server {
    child: Child,
    root: tempfile::TempDir,
    base: String,
}

fn data(root: &tempfile::TempDir) -> PathBuf {
    root.path().join("data")
}

fn admin(data: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .arg("admin")
        .args(args)
        .arg("--data-dir")
        .arg(data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn said(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

impl Server {
    fn start(root: tempfile::TempDir, more: &str) -> Server {
        let config = root.path().join("server.toml");
        fs::write(
            &config,
            format!(
                "listen = '127.0.0.1:0'\napi_listen = '127.0.0.1:0'\nlog_format = 'json'\n{more}"
            ),
        )
        .unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args(["server", "--config"])
            .arg(&config)
            .arg("--data-dir")
            .arg(data(&root))
            .env("NOTIFY_SOCKET", root.path().join("notify"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let (mut base, mut told) = (None, Vec::new());
        for line in lines.by_ref() {
            told.push(line.unwrap());
            let record: Value = serde_json::from_str(told.last().unwrap()).unwrap();
            let fields = &record["fields"];
            match fields["event"].as_str() {
                Some("api_listening") => {
                    base = fields["addr"].as_str().map(|addr| format!("http://{addr}"));
                }
                Some("service_initialized") => break,
                _ => {}
            }
        }
        // The pipe must not fill up.
        std::thread::spawn(move || lines.for_each(drop));
        Server {
            child,
            root,
            base: base.unwrap_or_else(|| panic!("the controller has no address: {told:#?}")),
        }
    }

    fn data(&self) -> PathBuf {
        data(&self.root)
    }

    fn ok(&self, args: &[&str], input: &str) -> String {
        let output = admin(&self.data(), args, input);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            said(&output.stderr)
        );
        said(&output.stdout)
    }

    fn get(&self, path: &str, token: &str) -> Value {
        let mut answer = ureq::get(&format!("{}/api/v1{path}", self.base))
            .header("authorization", &format!("Bearer {token}"))
            .call()
            .unwrap();
        serde_json::from_str(&answer.body_mut().read_to_string().unwrap()).unwrap()
    }

    fn signal(&self) {
        // SAFETY: signals the child this test started and has not reaped.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
    }

    fn exit(&mut self, within: Duration) -> Option<i32> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < deadline, "the controller is still up");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_running_controller_is_set_up_and_changed_without_a_stop() {
    let mut server = Server::start(tempfile::tempdir().unwrap(), "");
    server.ok(&["bootstrap", "--username", "root"], PASSWORD);
    let again = admin(
        &server.data(),
        &["bootstrap", "--username", "eve"],
        PASSWORD,
    );
    assert_eq!(again.status.code(), Some(2));
    assert!(said(&again.stderr).starts_with("error: bootstrap is already complete"));

    let tenant = server.ok(&["tenant", "create", "--slug", "acme"], "");
    server.ok(
        &["pool", "create", "--name", "builders", "--tenant", "acme"],
        "",
    );
    let token = server.ok(
        &[
            "token",
            "issue",
            "--user",
            "root",
            "--name",
            "ops",
            "--scope",
            "read,platform-admin",
        ],
        "",
    );
    assert_eq!(
        server.get("/admin/tenants", &token)["tenants"][0]["slug"],
        "acme"
    );
    let secret = server.ok(
        &[
            "worker",
            "enroll",
            "--pool",
            "builders",
            "--cpu-millis",
            "4000",
        ],
        "",
    );
    assert!(
        secret.starts_with("sntl_") && !secret.contains('\n'),
        "only the secret"
    );

    server.ok(&["settings", "set", "placement_order", "priority"], "");
    server.ok(
        &[
            "settings",
            "set",
            "source_destinations",
            "[\"https://git.example.com\"]",
        ],
        "",
    );
    let settings = server.get("/admin/settings", &token)["settings"].clone();
    assert_eq!(settings["placement_order"], "priority");
    let wrong = admin(&server.data(), &["settings", "set", "backup.keep", "0"], "");
    assert_eq!(wrong.status.code(), Some(2));
    assert!(
        said(&wrong.stderr).contains("backup.keep"),
        "{}",
        said(&wrong.stderr)
    );

    let created = server.ok(
        &["source", "create", "--tenant", &tenant, "--name", "app"],
        "",
    );
    let repo = serde_json::from_str::<Value>(&created).unwrap()["repo"].clone();
    let binding = json!({
        "binding": {
            "remote": "https://git.example.com/team/app.git",
            "allowed_refs": ["refs/heads/main"],
            "pipeline_path": ".sentinel.yml",
            "trust": "",
        },
        "credential": { "Https": { "username": "deploy", "secret": "s3cret" } },
    });
    let repo = repo.as_str().unwrap();
    server.ok(
        &["source", "bind", "--repo", repo, "--expected", "0"],
        &binding.to_string(),
    );
    let shown = server.ok(&["source", "show", "--repo", repo], "");
    assert!(
        shown.contains("git.example.com") && !shown.contains("s3cret"),
        "{shown}"
    );

    let backups = server.root.path().join("backups");
    let to = backups.to_str().unwrap();
    let report: Value =
        serde_json::from_str(&server.ok(&["backup", "create", "--to", to], "")).unwrap();
    assert!(report["id"].is_string());
    // What looks at files works beside a running controller too.
    server.ok(&["backup", "verify", "--dir", to], "");
    server.ok(&["upgrade", "check"], "");
    server.ok(&["diagnostics"], "");

    let copy = server.root.path().join("old.key");
    let key = admin(
        &server.data(),
        &["key", "rotate", "--backup", copy.to_str().unwrap()],
        "",
    );
    assert!(!copy.exists());
    assert_eq!(key.status.code(), Some(2));
    assert!(
        said(&key.stderr).contains("stop sentinel-server first"),
        "{}",
        said(&key.stderr)
    );

    let live = server.ok(&["settings", "show"], "");
    server.signal();
    assert_eq!(server.exit(Duration::from_secs(20)), Some(0));
    assert!(!server.data().join("admin.sock").exists());
    let offline = admin(&server.data(), &["settings", "show"], "");
    assert_eq!(
        said(&offline.stdout),
        live,
        "the same command on the same data"
    );
}

#[test]
fn the_socket_is_the_owners_and_nonsense_on_it_does_no_harm() {
    let server = Server::start(tempfile::tempdir().unwrap(), "");
    let socket = server.data().join("admin.sock");
    let mode = fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let refused = |frames: &[&[u8]]| {
        let mut stream = UnixStream::connect(&socket).unwrap();
        for frame in frames {
            let _ = stream.write_all(&(frame.len() as u32).to_be_bytes());
            let _ = stream.write_all(frame);
        }
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        String::from_utf8_lossy_owned(answer)
    };
    assert_eq!(refused(&[]), "");
    assert!(refused(&[b"not json", b""]).contains("cannot be read"));
    assert!(refused(&[br#"["run","list"]"#, b""]).contains("does not know this command"));
    assert!(refused(&[br#"["admin","sekret-canary"]"#, b""]).contains("does not know"));
    assert!(!refused(&[br#"["admin","sekret-canary"]"#, b""]).contains("canary"));
    let restore = br#"["admin","restore","--from","/x"]"#;
    assert!(refused(&[restore, b""]).contains("needs no controller"));
    let mut endless = UnixStream::connect(&socket).unwrap();
    endless.write_all(&u32::MAX.to_be_bytes()).unwrap();
    assert_eq!(
        endless.read(&mut [0; 1]).unwrap(),
        0,
        "a frame nobody may send"
    );
    drop(endless);
    // One that has its answer has given its place back: three are held here, and the fourth is free every time.
    let held: Vec<UnixStream> = (0..3)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    for _ in 0..2000 {
        assert!(!refused(&[b"not json", b""]).contains("busy"));
    }
    drop(held);
    std::thread::sleep(Duration::from_millis(300));
    // Callers that say nothing hold the four places for ten seconds at most, and the next one is told.
    let idle: Vec<UnixStream> = (0..4)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let busy = admin(&server.data(), &["status"], "");
    assert!(
        said(&busy.stderr).contains("busy"),
        "{}",
        said(&busy.stderr)
    );
    drop(idle);
    std::thread::sleep(Duration::from_millis(300));
    server.ok(&["status"], "");
}

/// A crash leaves the socket behind; it must neither stop the next start nor pass for a controller.
#[test]
fn a_socket_left_by_a_crash_is_in_nobodys_way() {
    let mut server = Server::start(tempfile::tempdir().unwrap(), "");
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    assert!(server.data().join("admin.sock").exists());
    let offline = admin(&server.data(), &["status"], "");
    assert!(offline.status.success(), "{}", said(&offline.stderr));
    let root = std::mem::replace(&mut server.root, tempfile::tempdir().unwrap());
    let server = Server::start(root, "");
    server.ok(&["status"], "");
}

/// The unit gives the controller 30 seconds. A backup that cannot finish must not use them up: here it waits for the
/// lock of its directory.
#[test]
fn a_stop_during_a_backup_takes_its_stated_time_and_is_told_to_the_service_manager() {
    let root = tempfile::tempdir().unwrap();
    let backups = root.path().join("backups");
    fs::create_dir(&backups).unwrap();
    let lock = fs::File::create(backups.join(".lock")).unwrap();
    lock.lock().unwrap();
    let manager = UnixDatagram::bind(root.path().join("notify")).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut server = Server::start(root, &format!("[backup]\ndir = '{}'\n", backups.display()));
    std::thread::sleep(Duration::from_millis(500));
    server.signal();
    assert_eq!(server.exit(Duration::from_secs(27)), Some(0));
    drop(lock);
    let mut told = Vec::new();
    let mut buffer = [0; 256];
    while let Ok(n) = manager.recv(&mut buffer) {
        told.push(String::from_utf8_lossy(&buffer[..n]).into_owned());
        if told.last().unwrap().starts_with("STOPPING=1") {
            break;
        }
    }
    let ready = told.iter().position(|state| state.starts_with("READY=1"));
    assert!(ready.is_some_and(|at| at < told.len() - 1), "{told:?}");
}
