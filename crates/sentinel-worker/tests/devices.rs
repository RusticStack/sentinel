#![cfg(target_os = "linux")]

//! What programs expect of `/dev`, `/proc` and `/sys` is there under the isolation of the run: the same script in a
//! rootless container, whose answers are the measure, and in a microVM (see `support/isolation.rs`).

#[path = "support/isolation.rs"]
mod isolation;

use std::time::Duration;

use sentinel_core::{AttemptId, WorkerId};
use sentinel_pipeline::run::StepCommand;
use sentinel_worker::podman::{self, Limits, Store};

const IMAGE: &str = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

/// `script` opens a terminal the way every program does, through `/dev/ptmx`, and runs its command in it.
const LOOK: &str = r#"
script -q -c 'echo terminal $(tty) $(stat -c %a $(tty))' /dev/null </dev/null | tr -d '\r'
echo ptmx $(readlink /dev/ptmx) $(stat -c %a /dev/pts/ptmx) $(stat -f -c %T /dev/pts)
for name in null zero full random urandom tty; do echo $name $(stat -c %a /dev/$name); done
for name in fd stdin stdout stderr; do echo $name $(readlink /dev/$name); done
echo through | cat /dev/stdin
echo through | cat /dev/fd/0
echo shm $(stat -c %a /dev/shm) $(stat -f -c %T /dev/shm)
echo mqueue $(stat -c %a /dev/mqueue)
echo proc $(stat -f -c %T /proc) sys $(stat -f -c %T /sys)
limit=$(cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max)
# What is written out may lie above what the job declared.
[ "$limit" -gt 0 ] && [ "$limit" -le $((640 << 20)) ] && echo limited
"#;

const FOUND: &str = "\
terminal /dev/pts/0 620
ptmx pts/ptmx 666 devpts
null 666
zero 666
full 666
random 666
urandom 666
tty 666
fd /proc/self/fd
stdin /proc/self/fd/0
stdout /proc/self/fd/1
stderr /proc/self/fd/2
through
through
shm 1777 tmpfs
mqueue 1777
proc proc sys sysfs
limited
";

#[test]
#[ignore = "needs rootless Podman (SENTINEL_PODMAN_TESTS=1) or a KVM host (SENTINEL_MICROVM_TESTS=1)"]
fn a_job_opens_a_terminal_and_finds_the_devices_that_programs_expect() {
    isolation::require();
    let root = tempfile::tempdir().unwrap();
    let authfile = sentinel_worker::images::prepare_anonymous_authfile(root.path()).unwrap();
    let limit = Duration::from_secs(600);
    podman::pull(IMAGE, &authfile, &Store::Shared, limit, &false.into()).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let attempt = AttemptId::new();
    let sandbox = isolation::start_sandbox(
        root.path(),
        WorkerId::new(),
        attempt,
        IMAGE,
        Limits {
            cpu_millis: 1000,
            memory_bytes: 512 << 20,
            pids: podman::DEFAULT_PIDS_LIMIT,
            disk_bytes: 1 << 30,
            lifetime_secs: 600,
        },
        workspace.path(),
        &Store::Shared,
    );
    let look = StepCommand {
        argv: ["/bin/sh", "-c", LOOK].map(String::from).to_vec(),
        script: None,
        env: Vec::new(),
        values: Vec::new(),
        secrets: Vec::new(),
        secret_files: Vec::new(),
        workdir: None,
        timeout_secs: 60,
    };
    let exit = sandbox.exec(&look, &[]);
    sandbox.destroy().unwrap();
    isolation::put_away(attempt, &Store::Shared);
    let exit = exit.unwrap();
    let found = String::from_utf8_lossy(&exit.stdout);
    assert_eq!(found, FOUND, "{}", String::from_utf8_lossy(&exit.stderr));
}
