//! A repository on a plain SSH server, from the poll to the job that passed, through the processes an operator runs.
#![cfg(all(target_os = "linux", feature = "server", feature = "worker"))]

#[path = "../../sentinel-git/tests/support/sshd.rs"]
mod sshd;

use std::{
    fs,
    io::Write,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension};

const PIPELINE: &str = "schema: 1
on: [push]
jobs:
  build:
    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
    steps: [{ id: s, run: 'grep -qx overtaken src.txt' }]
";

/// `jobs.state_code` of a job that passed.
const PASSED: i64 = 16;

/// Once a client has seen the overtaken commit on the branch, the newest one is there before the next client is
/// answered: a push between the poll and the first fetch.
const FORCED: &str = r#"#!/bin/sh
cd "$(dirname "$0")" || exit 1
exec 9>lock
flock 9
echo "${GIT_PROTOCOL:-none}" >>asked
if [ "$(git -C origin.git rev-parse refs/heads/main)" = "$(cat overtaken)" ]; then
    if [ -e seen ]; then git -C origin.git update-ref refs/heads/main "$(cat newest)"; else : >seen; fi
fi
exec 9>&-
exec git-shell -c "$SSH_ORIGINAL_COMMAND"
"#;

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn sentinel(args: &[&str], stdin: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(stdin.as_bytes()).unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{:?}: {}",
        &args[..2],
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// `sentinel server` or `sentinel worker`, ended the way a service manager does it.
struct Process {
    child: Child,
    log: std::path::PathBuf,
}

impl Process {
    fn start(kind: &str, config: &Path) -> Process {
        let log = config.with_extension("log");
        let child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .args([kind, "--config"])
            .arg(config)
            .args(["--log-format", "json"])
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        Process { child, log }
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    fn says(&mut self, event: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.log().contains(&format!("\"{event}\"")) {
            let up = self.child.try_wait().unwrap().is_none();
            assert!(
                up && Instant::now() < deadline,
                "no {event}: {}",
                self.log()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: signals the child this test started and has not reaped.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(20);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "needs sshd, rootless Podman and SENTINEL_AGENT, the static sentinel-agent"]
fn a_polled_commit_that_a_later_push_overtook_is_built() {
    assert!(
        std::env::var_os("SENTINEL_AGENT").is_some(),
        "SENTINEL_AGENT"
    );
    let server = sshd::serve(Some("forced"));
    let root = &*server.root;
    let forced = root.join("forced");
    fs::write(&forced, FORCED).unwrap();
    fs::set_permissions(&forced, fs::Permissions::from_mode(0o755)).unwrap();

    let work = root.join("work");
    fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q", "--initial-branch=main"]);
    let commit = |text: &str| {
        fs::write(work.join(".sentinel.yml"), PIPELINE).unwrap();
        fs::write(work.join("src.txt"), format!("{text}\n")).unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-qm", text]);
        let sha = git(&work, &["rev-parse", "HEAD"]);
        fs::write(root.join(text), &sha).unwrap();
        sha
    };
    let base = commit("base");
    let overtaken = commit("overtaken");
    commit("newest");
    git(root, &["clone", "-q", "--bare", "work", "origin.git"]);
    let origin = root.join("origin.git");
    git(&origin, &["update-ref", "refs/heads/main", &base]);

    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("controller");
    fs::create_dir(&data).unwrap();
    let data = data.to_str().unwrap();
    let admin = |path: &[&str], args: &[&str], stdin: &str| {
        let all = [&["admin"], path, &["--data-dir", data], args].concat();
        sentinel(&all, stdin).trim().to_owned()
    };
    admin(
        &["bootstrap"],
        &["--username", "root"],
        "correct horse battery staple",
    );
    admin(
        &["settings", "set"],
        &[
            "source_destinations",
            &serde_json::json!([server.address]).to_string(),
        ],
        "",
    );
    let tenant = admin(&["tenant", "create"], &["--slug", "acme"], "");
    let status = admin(&["status"], &[], "");
    let actor = status
        .split("subject=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap();
    admin(
        &["pool", "create"],
        &["--name", "local", "--tenant", "acme"],
        "",
    );
    let enrollment = admin(&["worker", "enroll"], &["--pool", "local"], "");
    let source = ["source", "--actor", actor];
    let created = admin(
        &source,
        &["create", "--tenant", &tenant, "--name", "app"],
        "",
    );
    let created: serde_json::Value = serde_json::from_str(&created).unwrap();
    let repo = created["repo"].as_str().unwrap();
    let binding = serde_json::json!({
        "binding": {
            "remote": format!("{}{}", server.address, origin.display()),
            "allowed_refs": ["refs/heads/main"],
            "pipeline_path": ".sentinel.yml",
            "trust": server.trust,
        },
        "credential": {"Ssh": {"private_key": server.private_key}},
        "forge": null,
    });
    admin(
        &source,
        &["bind", "--repo", repo, "--expected", "0"],
        &binding.to_string(),
    );
    admin(
        &source,
        &[
            "poll",
            "--repo",
            repo,
            "--interval",
            "10s",
            "--refs",
            "refs/heads/main",
        ],
        "",
    );

    let [link, api] = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let [link, api] = [link, api].map(|probe| probe.local_addr().unwrap());
    let config = temp.path().join("server.toml");
    fs::write(
        &config,
        format!("data_dir = '{data}'\nlisten = '{link}'\napi_listen = '{api}'\n"),
    )
    .unwrap();
    let mut controller = Process::start("server", &config);
    controller.says("api_listening");
    controller.says("link_listening");
    let config = temp.path().join("worker.toml");
    let machine = temp.path().join("worker");
    sentinel(
        &[
            "worker",
            "enroll",
            "--controller-url",
            &format!("http://{api}"),
            "--name",
            "w",
            "--config",
            config.to_str().unwrap(),
            "--data-dir",
            machine.to_str().unwrap(),
        ],
        &enrollment,
    );
    let mut worker = Process::start("worker", &config);
    worker.says("executor_ready");

    let database = Path::new(data).join("metadata.sqlite");
    let ask = |sql: &str, of: &[&str]| -> Option<(i64, Option<String>)> {
        Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(sql, rusqlite::params_from_iter(of), |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(180);
    let wait = |what: &str, done: &mut dyn FnMut() -> bool| {
        while !done() {
            let logs = || format!("{}\n{}", controller.log(), worker.log());
            assert!(Instant::now() < deadline, "{what}: {}", logs());
            thread::sleep(Duration::from_millis(100));
        }
    };
    wait("the first poll", &mut || {
        ask(
            "SELECT 1, NULL FROM poll_configs WHERE baseline_ms IS NOT NULL",
            &[],
        )
        .is_some()
    });
    // The first poll also asks for the default branch, over a connection of its own.
    thread::sleep(Duration::from_secs(2));
    git(&origin, &["update-ref", "refs/heads/main", &overtaken]);

    let mut ended = None;
    wait("the run of the overtaken commit", &mut || {
        ended = ask(
            "SELECT j.state_code, d.reason FROM webhook_deliveries d JOIN jobs j ON j.run_id = d.run_id
             WHERE d.new_sha = ?1 AND j.terminal_ms IS NOT NULL",
            &[&overtaken],
        );
        ended.is_some()
    });
    assert_eq!(
        ended.unwrap().0,
        PASSED,
        "{}\n{}",
        controller.log(),
        worker.log()
    );
    // Without these the run would show nothing: it was overtaken, and Git spoke version 0.
    assert_eq!(
        git(&origin, &["rev-parse", "refs/heads/main"]),
        fs::read_to_string(root.join("newest")).unwrap()
    );
    let asked = fs::read_to_string(root.join("asked")).unwrap();
    assert!(asked.lines().all(|protocol| protocol == "none"), "{asked}");
}
