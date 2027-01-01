//! How a job is held to its memory.
//!
//! Linux ends a job at `memory.max` although all it did was write files: those not yet written out can fill the limit
//! faster than they are reclaimed, on 6.8 in small jobs or near the limit, on 7.0 in most. So the job's limit is its
//! `memory.high`, from which on the kernel writes files out before it gives more memory, and `memory.max` lies [`GAP`]
//! above it. A job that really needs more would be slowed down for minutes between the two, so [`Relief`] takes
//! `memory.high` away from it.

use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, PipeWriter, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::mpsc::{Receiver, RecvTimeoutError},
    thread::JoinHandle,
    time::Duration,
};

/// Room for files that are being written out. With 16 MiB jobs of 512 MiB are ended, with 32 MiB those of 2 GiB and
/// with 48 MiB those of 4 GiB.
const GAP: u64 = 64 << 20;
/// Tasks waited for memory for a tenth of two seconds. Without privileges the window is a multiple of two seconds.
const STALLED: &[u8] = b"some 200000 2000000\0";
/// How often a job without its bound is looked at, and one whose kernel reports too little.
const LOOK: Duration = Duration::from_secs(1);

/// The `memory.max` of a job that asked for `limit` bytes, which are its `memory.high`.
pub(crate) fn most(limit: u64) -> u64 {
    limit.saturating_add(GAP)
}

/// Sets the `memory.high` of `cgroup`, the one with the `memory.max`, and says what is there instead if that fails.
/// Podman is not asked to: older crun puts what `--cgroup-conf` names into a cgroup below, where [`Relief`] would not take
/// it away again.
pub(crate) fn bound(cgroup: &Path, high: u64) -> Option<String> {
    let file = cgroup.join("memory.high");
    let found = match fs::write(&file, high.to_string()).and_then(|()| fs::read_to_string(&file)) {
        Ok(found) => found.trim().to_owned(),
        Err(error) if gone(&error) => return None,
        Err(error) => error.to_string(),
    };
    (!is(&found, high)).then(|| format!("memory.high {found} instead of {high}"))
}

/// What a process that saves a machine may have unwritten, with the pages of files it has read. Measured beside a job on a
/// disk limited to 48 MB/s: with 32 MiB a lookup and a new program took a quarter of a second, with 128 MiB eight seconds,
/// and without a bound a minute.
const UNWRITTEN: u64 = 32 << 20;

/// Has the cgroup of process `pid` wait for the disk with every small piece it writes from now on. Where the account's
/// writes are limited, all of it waits in one line: a job stands behind everything a snapshot has put there.
pub(crate) fn write_in_pieces(pid: u32) -> io::Result<()> {
    hold(&cgroup_of(pid)?, UNWRITTEN)
}

/// What a program that also needs more memory as it goes may take until the next look, and have unwritten.
const GROWS: u64 = 128 << 20;

/// The same for a program that runs for long, whose need changes: looks every second until `ended` has no sender. Nothing
/// happens before the process is in the unit `unit`, because until then it is in the cgroup of this one.
pub(crate) fn keep_writing_in_pieces(pid: u32, unit: &str, ended: &Receiver<()>) -> io::Result<()> {
    while ended.recv_timeout(LOOK) == Err(RecvTimeoutError::Timeout) {
        let held = cgroup_of(pid).and_then(|cgroup| {
            if cgroup.file_name().is_some_and(|name| name == unit) {
                hold(&cgroup, GROWS)
            } else {
                Ok(())
            }
        });
        match held {
            Err(error) if !gone(&error) => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

fn cgroup_of(pid: u32) -> io::Result<PathBuf> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let path = text
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or(io::ErrorKind::NotFound)?;
    Ok(Path::new("/sys/fs/cgroup").join(path))
}

/// Leaves `cgroup` with `room` beside what it needs now.
fn hold(cgroup: &Path, room: u64) -> io::Result<()> {
    // Its own memory shall not make room for what it writes. A kernel without swap has no such file.
    let _ = fs::write(cgroup.join("memory.swap.max"), "0");
    let used = needed(&fs::read_to_string(cgroup.join("memory.stat"))?);
    match bound(cgroup, used + room) {
        None => Ok(()),
        Some(instead) => Err(io::Error::other(instead)),
    }
}

/// Whether `found` is the bound `high`, of which the kernel keeps whole pages.
fn is(found: &str, high: u64) -> bool {
    found
        .parse::<u64>()
        .is_ok_and(|found| high.abs_diff(found) <= 64 << 10)
}

/// Watches one cgroup for as long as it lives. It sleeps until the kernel reports that the job waits for memory.
#[derive(Debug)]
pub(crate) struct Relief {
    stop: Option<PipeWriter>,
    thread: Option<JoinHandle<()>>,
}

impl Relief {
    /// For a cgroup whose `memory.high` is `high`.
    pub fn start(cgroup: &Path, high: u64) -> io::Result<Relief> {
        let (stopped, stop) = io::pipe()?;
        let cgroup = cgroup.to_owned();
        let thread = std::thread::Builder::new()
            .name("sentinel-memory".into())
            .stack_size(64 << 10)
            .spawn(move || watch(&cgroup, high, &stopped.into()))?;
        Ok(Relief {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for Relief {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn watch(cgroup: &Path, high: u64, stopped: &OwnedFd) {
    let bound = cgroup.join("memory.high");
    let stalled = stalled(cgroup).ok();
    let mut written = written(&bound).ok();
    let mut lifted = false;
    // A worker short of descriptors fails here for a moment. Giving up would leave the job slowed down for good.
    let mut failed = false;
    loop {
        let mut wait = [
            (stopped.as_raw_fd(), libc::POLLIN),
            (stalled.as_ref().map_or(-1, File::as_raw_fd), libc::POLLPRI),
            (written.as_ref().map_or(-1, File::as_raw_fd), libc::POLLIN),
        ]
        .map(|(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        });
        let limit = (lifted || failed || stalled.is_none() || written.is_none()).then_some(LOOK);
        if crate::step_agent::poll(&mut wait, limit).is_err()
            || wait[0].revents != 0
            || wait[1].revents & libc::POLLERR != 0
        {
            return;
        }
        if let Some(file) = written.as_mut().filter(|_| wait[2].revents != 0) {
            // Only that there was one counts. An event without a name has 16 bytes.
            let told = file.read(&mut [0; 256]).is_ok_and(|read| read > 0);
            if !told {
                written = None;
            }
        }
        let stat = match fs::read_to_string(cgroup.join("memory.stat")) {
            Ok(stat) => stat,
            Err(error) if gone(&error) => return,
            Err(_) => {
                failed = true;
                continue;
            }
        };
        lifted = needed(&stat) > high;
        // Read each time: `systemctl daemon-reload` writes what systemd knows, which is no bound. Linux 7 ends the job as
        // soon as it is at `memory.max` then.
        let set = fs::read_to_string(&bound).and_then(|found| {
            let found = found.trim();
            if lifted && found != "max" {
                fs::write(&bound, "max")
            } else if !lifted && !is(found, high) {
                fs::write(&bound, high.to_string())
            } else {
                Ok(())
            }
        });
        failed = match set {
            Ok(()) => false,
            Err(error) if gone(&error) => return,
            Err(_) => true,
        };
    }
}

/// Whether the cgroup was removed, before its file was opened or after.
fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENODEV)
}

/// Readable by `POLLPRI` each time the cgroup's tasks were [`STALLED`], for as long as it is open.
fn stalled(cgroup: &Path) -> io::Result<File> {
    let mut file = File::options()
        .read(true)
        .write(true)
        .open(cgroup.join("memory.pressure"))?;
    file.write_all(STALLED)?;
    Ok(file)
}

/// Readable by `POLLIN` each time somebody wrote to `file`.
fn written(file: &Path) -> io::Result<File> {
    let path = CString::new(file.as_os_str().as_bytes())?;
    // SAFETY: it takes only flags.
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above opened it, and nobody else has it.
    let events = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    // SAFETY: `path` is a string that ends in a zero and lives until the call returns.
    if unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_MODIFY) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(events)
}

/// The bytes the job cannot do without: all but the files the kernel could write out and drop. `inactive_file` and
/// `active_file` would not say how much those are, because the kernel takes what it is writing out off its lists, and
/// neither would the difference to `memory.current`: the statistics lag behind it while a job grows.
pub(crate) fn needed(stat: &str) -> u64 {
    let of = |name| {
        let mut entries = stat.lines().filter_map(|line| line.split_once(' '));
        let found = entries.find(|(key, _)| *key == name);
        found.and_then(|(_, bytes)| bytes.parse().ok()).unwrap_or(0)
    };
    let kernel = u64::saturating_sub(of("kernel"), of("slab_reclaimable"));
    // What waits in sockets is in none of the others.
    of("anon") + of("shmem") + of("sock") + kernel
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bound_that_is_not_there_is_told() {
        let cgroup = tempfile::tempdir().unwrap();
        assert_eq!(bound(&cgroup.path().join("ended"), 512 << 20), None);
        assert_eq!(bound(cgroup.path(), 512 << 20), None);
        let file = cgroup.path().join("memory.high");
        assert_eq!(fs::read_to_string(&file).unwrap(), "536870912");
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        let told = bound(cgroup.path(), 512 << 20).unwrap();
        assert!(told.ends_with("instead of 536870912"), "{told}");
    }

    #[test]
    fn files_that_can_be_written_out_are_not_needed() {
        let stat = "anon 650\nfile 350\nkernel 40\nshmem 50\nsock 5\nfile_writeback 200\ninactive_file 50\nactive_file 50\nslab_reclaimable 10\n";
        assert_eq!(needed(stat), 735);
    }

    /// Needs the account's own systemd, as microVMs do.
    #[test]
    #[ignore = "needs systemd-run --user and a disk with a limit"]
    fn a_unit_that_writes_for_long_leaves_little_unwritten() {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let unit = format!("sentinel-test-pieces-{}", std::process::id());
        let mut child = std::process::Command::new("systemd-run")
            .args(["--user", "--scope", "--quiet", "--collect", "--unit", &unit])
            .args(["-p", "MemoryMax=9G", "--", "sh", "-c"])
            // The first look comes before the first byte, as podman does in a build.
            .arg("sleep 3; exec dd if=/dev/zero bs=1M count=2500 status=none of=$0")
            .arg(dir.path().join("large"))
            .spawn()
            .unwrap();
        let (going, ended) = std::sync::mpsc::channel();
        let pid = child.id();
        let scope_name = format!("{unit}.scope");
        let most = std::thread::scope(|scope| {
            scope.spawn(|| keep_writing_in_pieces(pid, &scope_name, &{ ended }).unwrap());
            let mut most = 0;
            while child.try_wait().unwrap().is_none() {
                let stat = cgroup_of(pid)
                    .and_then(|cgroup| fs::read_to_string(cgroup.join("memory.stat")));
                if let Ok(stat) = stat {
                    let of = |name| {
                        let line = stat.lines().find_map(|line| line.strip_prefix(name));
                        line.map_or(0, |bytes| bytes.trim().parse::<u64>().unwrap())
                    };
                    most = most.max(of("file_dirty ") + of("file_writeback "));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            drop(going);
            most
        });
        println!("at most {} MiB unwritten", most >> 20);
        assert!(most > 0, "nothing was written");
        assert!(most < 2 * GROWS, "{most}");
    }

    #[test]
    fn a_bound_that_systemd_took_away_is_set_again() {
        let cgroup = tempfile::tempdir().unwrap();
        let bound = cgroup.path().join("memory.high");
        fs::write(cgroup.path().join("memory.stat"), "anon 100\n").unwrap();
        fs::write(&bound, "536870912\n").unwrap();
        let (stopped, stop) = io::pipe().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| watch(cgroup.path(), 536_870_912, &stopped.into()));
            std::thread::sleep(LOOK / 2);
            // Not truncated, which would be a write of its own.
            let mut file = File::options().write(true).open(&bound).unwrap();
            file.write_all(b"max      \n").unwrap();
            std::thread::sleep(LOOK / 4);
            drop(stop);
        });
        assert_eq!(fs::read_to_string(bound).unwrap(), "536870912");
    }

    #[test]
    fn a_job_is_still_relieved_after_its_memory_could_not_be_read_once() {
        let cgroup = tempfile::tempdir().unwrap();
        let [stat, bound] = ["memory.stat", "memory.high"].map(|file| cgroup.path().join(file));
        fs::create_dir(&stat).unwrap();
        fs::write(&bound, "100").unwrap();
        let (stopped, stop) = io::pipe().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| watch(cgroup.path(), 100, &stopped.into()));
            std::thread::sleep(LOOK * 3 / 2);
            fs::remove_dir(&stat).unwrap();
            // Renamed into place: an empty file would say that nothing is needed.
            fs::write(cgroup.path().join("new"), "anon 101\n").unwrap();
            fs::rename(cgroup.path().join("new"), &stat).unwrap();
            std::thread::sleep(LOOK * 5 / 2);
            drop(stop);
        });
        assert_eq!(fs::read_to_string(bound).unwrap(), "max");
    }
}
