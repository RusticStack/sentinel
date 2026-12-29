//! Whether a pull still gets anything. A registry that stops sending leaves Podman waiting on an open connection without an
//! end, and a quiet pull says nothing about how far it is, so its processes' transfer counters are read instead.

use std::{
    fs,
    time::{Duration, Instant},
};

/// Less than this moved in the whole time is silence. The threads of an idle Podman wake each other with 8 bytes at a time
/// and come to 2 KiB a minute that way on two processors.
const LEAST_BYTES: u64 = 16 << 10;

/// Processes of one pull that are looked at.
const MAX_PROCESSES: usize = 64;

pub(crate) struct Silence {
    bound: Duration,
    moved: u64,
    since: Instant,
    looked: Instant,
}

impl Silence {
    pub(crate) fn new(bound: Duration) -> Silence {
        let now = Instant::now();
        Silence {
            bound,
            moved: 0,
            since: now,
            looked: now,
        }
    }

    /// Whether `pid` and what it started have moved nothing for the whole bound. Time in which that cannot be read does not
    /// count, nor does waiting for the disk or for a lock another Podman holds on the image store. Neither starts the
    /// bound anew: on a machine short of memory even an idle Podman waits for the disk now and then.
    pub(crate) fn lasted(&mut self, pid: u32) -> bool {
        let now = Instant::now();
        let passed = now.duration_since(self.looked);
        if passed < self.bound / 12 {
            return false;
        }
        self.looked = now;
        let processes = tree(pid).unwrap_or_default();
        let moved: Option<u64> = processes.iter().map(|pid| transferred(*pid)).sum();
        match moved.filter(|_| !processes.is_empty()) {
            // A child that ended takes its share out of the sum: that is a change too.
            Some(moved) if self.moved.abs_diff(moved) >= LEAST_BYTES => {
                self.moved = moved;
                self.since = now;
            }
            Some(_) if !processes.iter().any(|pid| held_up(*pid)) => {}
            _ => self.since += passed,
        }
        now.duration_since(self.since) >= self.bound
    }
}

fn threads(pid: u32) -> impl Iterator<Item = std::path::PathBuf> {
    fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|thread| thread.path())
}

/// `pid` and its descendants, or nothing where the kernel does not list them.
fn tree(pid: u32) -> Option<Vec<u32>> {
    let mut found = vec![pid];
    let mut next = 0;
    while let Some(&pid) = found.get(next) {
        next += 1;
        for thread in threads(pid) {
            match fs::read_to_string(thread.join("children")) {
                Ok(children) => {
                    found.extend(
                        children
                            .split_whitespace()
                            .filter_map(|c| c.parse::<u32>().ok()),
                    );
                }
                Err(_) if !thread.exists() => {}
                Err(_) => return None,
            }
        }
        if found.len() > MAX_PROCESSES {
            return None;
        }
    }
    Some(found)
}

/// What a process has read and written so far, sockets included.
fn transferred(pid: u32) -> Option<u64> {
    let io = fs::read_to_string(format!("/proc/{pid}/io")).ok()?;
    let field = |name: &str| {
        io.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok())
    };
    Some(field("rchar:")?.wrapping_add(field("wchar:")?))
}

/// Whether a thread waits for the disk or for a file lock.
fn held_up(pid: u32) -> bool {
    threads(pid).any(|thread| {
        let on_disk = fs::read_to_string(thread.join("stat")).is_ok_and(|stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('D'))
        });
        on_disk
            || fs::read_to_string(thread.join("syscall")).is_ok_and(|call| {
                call.split_whitespace()
                    .next()
                    .and_then(|number| number.parse::<libc::c_long>().ok())
                    .is_some_and(|number| number == libc::SYS_fcntl || number == libc::SYS_flock)
            })
    })
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command};

    use super::*;

    const BOUND: Duration = Duration::from_millis(1200);

    struct Shell(Child);

    impl Shell {
        fn new(script: &str) -> Shell {
            use std::os::unix::process::CommandExt;
            Shell(
                Command::new("sh")
                    .args(["-c", script])
                    .process_group(0)
                    .spawn()
                    .unwrap(),
            )
        }

        fn silent_within(&self, time: Duration) -> bool {
            let mut silence = Silence::new(BOUND);
            let end = Instant::now() + time;
            while Instant::now() < end {
                if silence.lasted(self.0.id()) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        }
    }

    impl Drop for Shell {
        fn drop(&mut self) {
            // SAFETY: a plain syscall on the process group of this test's own child.
            unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
            let _ = self.0.wait();
        }
    }

    #[test]
    fn a_process_that_only_waits_is_silent() {
        let shell = Shell::new("sleep 60; true");
        assert!(shell.silent_within(Duration::from_secs(30)));
    }

    #[test]
    fn bytes_that_a_child_moves_are_not_silence() {
        let shell = Shell::new(
            "(while :; do head -c 4096 /dev/zero >&3; sleep 0.1; done) 3>/dev/null; true",
        );
        assert!(!shell.silent_within(BOUND * 4));
    }

    #[test]
    fn waiting_for_a_lock_is_not_silence() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().lock().unwrap();
        let shell = Shell::new(&format!("flock '{}' true; true", file.path().display()));
        assert!(!shell.silent_within(BOUND * 4));
    }

    #[test]
    fn short_waits_do_not_start_the_bound_anew() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().lock().unwrap();
        let shell = Shell::new(&format!(
            r#"exec python3 -c '
import fcntl, signal, time
class Enough(Exception): pass
def enough(*_): raise Enough
signal.signal(signal.SIGALRM, enough)
lock = open("{}")
while True:
    signal.setitimer(signal.ITIMER_REAL, 0.25)
    try: fcntl.flock(lock, fcntl.LOCK_EX)
    except Enough: pass
    time.sleep(0.5)
'"#,
            file.path().display()
        ));
        assert!(shell.silent_within(BOUND * 10));
    }
}
