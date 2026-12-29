//! How a job is held to its memory.
//!
//! From some release after 6.8 on, Linux ends a job at `memory.max` although all it did was write files: those not yet
//! written out fill the limit faster than they can be reclaimed. There the job's limit is its `memory.high`, from which
//! on the kernel writes files out before it gives more memory, and `memory.max` lies [`GAP`] above it. A job that really
//! needs more would be slowed down for minutes between the two, so [`Relief`] takes `memory.high` away from it.

use std::{
    fs::{self, File},
    io::{self, PipeWriter, Write},
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    sync::OnceLock,
    thread::JoinHandle,
    time::Duration,
};

/// Room for files that are being written out. With 16 MiB jobs of 512 MiB are ended, with 32 MiB those of 2 GiB and
/// with 48 MiB those of 4 GiB.
const GAP: u64 = 64 << 20;
/// Tasks waited for memory for a tenth of two seconds. Without privileges the window is a multiple of two seconds.
const STALLED: &[u8] = b"some 200000 2000000\0";
/// How often a job without its bound is looked at, and one whose kernel reports no pressure.
const LOOK: Duration = Duration::from_secs(1);

/// The `memory.high` and `memory.max` of a job that asked for `limit` bytes.
pub(crate) fn bounds(limit: u64) -> (Option<u64>, u64) {
    static WRITES_COUNT: OnceLock<bool> = OnceLock::new();
    let writes_count = *WRITES_COUNT.get_or_init(|| {
        fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|release| ends_writers(&release))
    });
    if writes_count {
        (Some(limit), limit.saturating_add(GAP))
    } else {
        (None, limit)
    }
}

/// Whether this kernel ends jobs for what they write. 6.8 does not and 7.0 does; between them it is assumed.
fn ends_writers(release: &str) -> bool {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|number| number.parse::<u32>().unwrap_or(0));
    (numbers.next(), numbers.next()) > (Some(6), Some(8))
}

/// Watches one cgroup for as long as it lives. It sleeps until the kernel reports that the job waits for memory.
#[derive(Debug)]
pub(crate) struct Relief {
    stop: Option<PipeWriter>,
    thread: Option<JoinHandle<()>>,
}

impl Relief {
    /// Nothing where a job of `limit` bytes has no `memory.high`.
    pub fn start(cgroup: &Path, limit: u64) -> io::Result<Option<Relief>> {
        bounds(limit)
            .0
            .map(|high| Relief::from(cgroup, high))
            .transpose()
    }

    /// For a cgroup whose `memory.high` is `high`.
    pub fn from(cgroup: &Path, high: u64) -> io::Result<Relief> {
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
    let mut lifted = false;
    // A worker short of descriptors fails here for a moment. Giving up would leave the job slowed down for good.
    let mut failed = false;
    loop {
        let mut wait = [
            (stopped.as_raw_fd(), libc::POLLIN),
            (stalled.as_ref().map_or(-1, File::as_raw_fd), libc::POLLPRI),
        ]
        .map(|(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        });
        let limit = (lifted || failed || stalled.is_none()).then_some(LOOK);
        if crate::step_agent::poll(&mut wait, limit).is_err()
            || wait[0].revents != 0
            || wait[1].revents & libc::POLLERR != 0
        {
            return;
        }
        let stat = match fs::read_to_string(cgroup.join("memory.stat")) {
            Ok(stat) => stat,
            Err(error) if gone(&error) => return,
            Err(_) => {
                failed = true;
                continue;
            }
        };
        let needed = needed(&stat);
        let exceeded = needed > high;
        if exceeded != lifted {
            let value = if exceeded {
                "max".into()
            } else {
                high.to_string()
            };
            match fs::write(&bound, value) {
                Ok(()) => lifted = exceeded,
                Err(error) if gone(&error) => return,
                Err(_) => {
                    failed = true;
                    continue;
                }
            }
        }
        failed = false;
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

/// The bytes the job cannot do without: all but the files the kernel could write out and drop. `inactive_file` and
/// `active_file` would not say how much those are, because the kernel takes what it is writing out off its lists, and
/// neither would the difference to `memory.current`: the statistics lag behind it while a job grows.
fn needed(stat: &str) -> u64 {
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
    fn only_kernels_after_6_8_end_jobs_for_what_they_write() {
        for (release, ends) in [
            ("5.15.0-100-generic", false),
            ("6.8.0-90-generic", false),
            ("6.9.1", true),
            ("6.12.0-55.el10.x86_64", true),
            ("7.0.0-42-generic", true),
            ("", false),
        ] {
            assert_eq!(ends_writers(release), ends, "{release}");
        }
    }

    #[test]
    fn files_that_can_be_written_out_are_not_needed() {
        let stat = "anon 650\nfile 350\nkernel 40\nshmem 50\nsock 5\nfile_writeback 200\ninactive_file 50\nactive_file 50\nslab_reclaimable 10\n";
        assert_eq!(needed(stat), 735);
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
