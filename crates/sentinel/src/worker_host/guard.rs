//! Lifts the limit on writes while somebody waits behind it for too long, and puts it back.
//!
//! What a job in a container writes with direct I/O queues at the limit without a bound. An fsync behind it cannot be
//! ended, and a kernel with `kernel.hung_task_panic` restarts the machine after `kernel.hung_task_timeout_secs`. Without
//! the limit the queue is on the disk in seconds.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use super::ACCOUNT;
use crate::host::{self, Failure, Host, Layout, Result, at, disk, must};

const LOOK: Duration = Duration::from_secs(5);
/// The kernel's own patience is 120 s unless somebody changed it. What waits has to reach the disk in what is left.
const LONG: Duration = Duration::from_secs(40);
/// The limit comes back when nobody has waited for this long.
const CALM: Duration = Duration::from_secs(30);
/// Who still waits this long after the limit is gone waits for something else.
const OTHERS: Duration = Duration::from_secs(60);
/// What was limited, for a guard that starts after one that was killed.
const STATE: &str = "run/sentinel-worker-guard";

/// Starts the guard, or a new one in place of an older release's, where the kernel makes one necessary.
pub fn start(layout: &Layout, host: &mut dyn Host, waiting: &disk::Waiting) -> Result<()> {
    host.run(&["systemctl", "stop", disk::GUARD]);
    if !waiting.panics() || waiting.limits().is_empty() {
        return Ok(());
    }
    let program = layout.prefix.join("current/sentinel").display().to_string();
    must(
        host,
        &[
            "systemd-run",
            "--quiet",
            "--collect",
            &format!("--unit={}", disk::GUARD),
            "--description=Lifts the write limit of the Sentinel worker while somebody waits behind it for too long",
            "--property=Restart=on-failure",
            "--property=TimeoutStopSec=90",
            "--property=OOMScoreAdjust=-900",
            "--property=MemoryMax=64M",
            &program,
            "worker",
            "guard-writes",
        ],
    )
    .map(drop)
}

/// Runs until it is told to end, or until there is nothing to guard.
pub fn run(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    if !host.is_root() {
        return Err(Failure::refused("run it as root, for example with sudo"));
    }
    let uid = host::ids(host, ACCOUNT)?.uid;
    let (told, end) = mpsc::channel();
    ctrlc::set_handler(move || drop(told.send(())))
        .map_err(|error| Failure::failed(format!("cannot wait for signals: {error}")))?;
    let Some(waiting) = disk::Waiting::at(&layout.data, uid) else {
        return Ok(());
    };
    let mut guard = Guard::new(&layout.root, waiting)?;
    let mut pressure = Pressure::default();
    let mut ending = false;
    loop {
        if pressure.rose(&layout.root) || guard.is_busy() {
            guard.look(Instant::now(), &waits(&layout.root), ending)?;
        }
        if guard.lifted.is_none() && (ending || guard.waiting.limits().is_empty()) {
            return Ok(());
        }
        if ending {
            std::thread::sleep(LOOK);
        } else {
            ending = end.recv_timeout(LOOK).is_ok();
        }
    }
}

/// A thread in one uninterruptible wait. Another wait of the same thread has other switches, as for the kernel's own check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Wait {
    thread: u32,
    switches: [u64; 2],
    name: String,
}

struct Guard {
    waiting: disk::Waiting,
    state: PathBuf,
    since: HashMap<Wait, Instant>,
    /// They did not get on without the limit.
    others: HashSet<Wait>,
    lifted: Option<Instant>,
    /// When somebody last waited.
    waited: Option<Instant>,
}

impl Guard {
    fn new(root: &Path, waiting: disk::Waiting) -> Result<Self> {
        let guard = Self {
            waiting,
            state: root.join(STATE),
            since: HashMap::new(),
            others: HashSet::new(),
            lifted: None,
            waited: None,
        };
        guard.put_back()?;
        Ok(guard)
    }

    fn is_busy(&self) -> bool {
        self.lifted.is_some() || !self.since.is_empty()
    }

    fn look(&mut self, now: Instant, waits: &[Wait], ending: bool) -> Result<()> {
        self.since = waits
            .iter()
            .map(|wait| (wait.clone(), *self.since.get(wait).unwrap_or(&now)))
            .collect();
        self.others.retain(|wait| self.since.contains_key(wait));
        let longest = self
            .since
            .iter()
            .filter(|(wait, since)| **since < now && !self.others.contains(*wait))
            .min_by_key(|(_, since)| **since)
            .map(|(wait, since)| (wait.clone(), now - *since));
        if let Some((wait, long)) = &longest {
            self.waited = Some(now);
            if (*long >= LONG || ending) && self.lift()? {
                self.lifted = Some(now);
                eprintln!(
                    "<3>THE LIMIT ON WRITES IS OFF: {} ({}) has waited {} s without a break, and nothing else ends that",
                    wait.name.escape_debug(),
                    wait.thread,
                    long.as_secs()
                );
            }
        }
        let Some(lifted) = self.lifted else {
            return Ok(());
        };
        if now - lifted >= OTHERS {
            let still = self.since.iter().filter(|(_, since)| **since < lifted);
            self.others.extend(still.map(|(wait, _)| wait.clone()));
        }
        let quiet = now - self.waited.map_or(lifted, |waited| waited.max(lifted));
        if quiet >= if ending { LOOK } else { CALM } || (ending && now - lifted >= OTHERS) {
            self.put_back()?;
            self.lifted = None;
            eprintln!("<4>the limit on writes is back after {} s", (now - lifted).as_secs());
        }
        Ok(())
    }

    /// Whether there was a limit to lift.
    fn lift(&self) -> Result<bool> {
        let limits = self.waiting.limits();
        if limits.is_empty() {
            return Ok(false);
        }
        let lines: String = limits
            .iter()
            .map(|(path, bytes)| format!("{bytes} {}\n", path.display()))
            .collect();
        host::replace(&self.state, lines.as_bytes(), 0o600)?;
        for (path, _) in &limits {
            self.waiting.limit(path, None)?;
        }
        Ok(true)
    }

    fn put_back(&self) -> Result<()> {
        let Ok(text) = fs::read_to_string(&self.state) else {
            return Ok(());
        };
        let now = self.waiting.limits();
        for (bytes, path) in text.lines().filter_map(|line| line.split_once(' ')) {
            let path = Path::new(path);
            // Somebody may have set another one meanwhile.
            if let Ok(bytes) = bytes.parse()
                && !now.iter().any(|(of, _)| of == path)
            {
                self.waiting.limit(path, Some(bytes))?;
            }
        }
        fs::remove_file(&self.state).map_err(at("remove", &self.state))
    }
}

/// How long anything has waited for any disk. While that does not grow nobody has to be looked for.
#[derive(Default)]
struct Pressure(Option<u64>);

impl Pressure {
    fn rose(&mut self, root: &Path) -> bool {
        let text = fs::read_to_string(root.join("proc/pressure/io")).unwrap_or_default();
        let Some(total) = text
            .lines()
            .next()
            .and_then(|some| some.rsplit_once("total=")?.1.parse::<u64>().ok())
        else {
            // This kernel does not measure it.
            return true;
        };
        // One that waits counts for as much as one busy processor.
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get() as u128);
        let one = (LOOK.as_micros() / cores / 4) as u64;
        self.0
            .replace(total)
            .is_none_or(|last| total.saturating_sub(last) > one)
    }
}

/// Every thread of the machine in an uninterruptible wait: a `sync` from outside the worker waits behind its jobs too.
fn waits(root: &Path) -> Vec<Wait> {
    let mut found = Vec::new();
    let numbers = |dir: &Path| -> Vec<u32> {
        let names = fs::read_dir(dir).into_iter().flatten().flatten();
        names
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect()
    };
    let proc = root.join("proc");
    for process in numbers(&proc) {
        let tasks = proc.join(process.to_string()).join("task");
        for thread in numbers(&tasks) {
            found.extend(wait(&tasks.join(thread.to_string()), thread));
        }
    }
    found
}

fn wait(task: &Path, thread: u32) -> Option<Wait> {
    // The name can hold anything, parentheses too.
    let stat = String::from_utf8_lossy_owned(fs::read(task.join("stat")).ok()?);
    let (head, rest) = stat.rsplit_once(") ")?;
    if !rest.starts_with('D') {
        return None;
    }
    let status = String::from_utf8_lossy_owned(fs::read(task.join("status")).ok()?);
    let count = |key: &str| {
        let value = status.lines().find_map(|line| line.strip_prefix(key))?;
        value.trim().parse().ok()
    };
    Some(Wait {
        thread,
        switches: [
            count("voluntary_ctxt_switches:")?,
            count("nonvoluntary_ctxt_switches:")?,
        ],
        name: head.split_once('(')?.1.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLICE: &str = "sys/fs/cgroup/user.slice/user-998.slice/io.max";

    fn machine() -> (tempfile::TempDir, Guard) {
        let dir = tempfile::tempdir().unwrap();
        for path in ["run", "sys/fs/cgroup/user.slice/user-998.slice"] {
            fs::create_dir_all(dir.path().join(path)).unwrap();
        }
        fs::write(
            dir.path().join(SLICE),
            "7:3 rbps=max wbps=100000000 riops=max wiops=max\n",
        )
        .unwrap();
        let guard = guard(dir.path());
        (dir, guard)
    }

    fn guard(root: &Path) -> Guard {
        Guard::new(root, disk::Waiting::of(root, "7:3", 998))
            .map_err(|f| f.message)
            .unwrap()
    }

    fn one(switches: u64) -> Wait {
        Wait {
            thread: 7,
            switches: [switches, 0],
            name: "dd".into(),
        }
    }

    /// Looks every five seconds and says when the limit was off.
    fn off(root: &Path, guard: &mut Guard, looks: u64, waits: impl Fn(u64) -> Vec<Wait>) -> Vec<u64> {
        let start = Instant::now();
        (0..looks)
            .map(|look| look * LOOK.as_secs())
            .filter(|&at| {
                guard
                    .look(start + Duration::from_secs(at), &waits(at), false)
                    .map_err(|f| f.message)
                    .unwrap();
                fs::read_to_string(root.join(SLICE)).unwrap().contains("wbps=max")
            })
            .collect()
    }

    #[test]
    fn the_limit_goes_when_one_wait_is_long_and_comes_back_when_nobody_waits() {
        let (dir, mut guard) = machine();
        let seen = off(dir.path(), &mut guard, 40, |at| {
            if at < 50 { vec![one(1)] } else { Vec::new() }
        });
        assert_eq!((seen[0], *seen.last().unwrap()), (40, 70));
        let line = fs::read_to_string(dir.path().join(SLICE)).unwrap();
        assert_eq!(line, "7:3 wbps=100000000");
        assert!(!dir.path().join(STATE).exists());
    }

    #[test]
    fn many_short_waits_leave_the_limit_alone() {
        let (dir, mut guard) = machine();
        let seen = off(dir.path(), &mut guard, 40, |at| vec![one(at / 20)]);
        assert_eq!(seen, [0; 0]);
    }

    #[test]
    fn who_does_not_get_on_without_the_limit_does_not_keep_it_away() {
        let (dir, mut guard) = machine();
        let seen = off(dir.path(), &mut guard, 100, |_| vec![one(1)]);
        assert_eq!((seen[0], *seen.last().unwrap()), (40, 125));
    }

    #[test]
    fn a_guard_that_was_killed_is_followed_by_one_that_puts_the_limit_back() {
        let (dir, mut killed) = machine();
        assert_eq!(off(dir.path(), &mut killed, 9, |_| vec![one(1)]), [40]);
        drop(killed);
        guard(dir.path());
        let line = fs::read_to_string(dir.path().join(SLICE)).unwrap();
        assert_eq!(line, "7:3 wbps=100000000");
    }

    #[test]
    fn a_thread_that_waits_is_read_as_the_kernel_writes_it() {
        let dir = tempfile::tempdir().unwrap();
        for (thread, state) in [(41, "D (disk sleep)"), (42, "S (sleeping)")] {
            let task = dir.path().join(format!("proc/41/task/{thread}"));
            fs::create_dir_all(&task).unwrap();
            let letter = &state[..1];
            fs::write(task.join("stat"), format!("{thread} (a) D (b) {letter} 1 41\n")).unwrap();
            let text = format!(
                "Name:\ta) D (b\nState:\t{state}\nvoluntary_ctxt_switches:\t12\nnonvoluntary_ctxt_switches:\t3\n"
            );
            fs::write(task.join("status"), text).unwrap();
        }
        let expected = Wait {
            thread: 41,
            switches: [12, 3],
            name: "a) D (b".into(),
        };
        assert_eq!(waits(dir.path()), [expected]);
    }

    #[test]
    fn trial_cost() {
        let start = Instant::now();
        let mut n = 0;
        for _ in 0..100 { n += waits(Path::new("/")).len(); }
        let threads: usize = fs::read_dir("/proc").unwrap().flatten().filter_map(|e| Some(fs::read_dir(e.path().join("task")).ok()?.count())).sum();
        eprintln!("TRIAL {:?} a scan of {threads} threads, {n}", start.elapsed() / 100);
    }

    #[test]
    fn nobody_is_looked_for_while_nothing_waits_for_a_disk() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proc/pressure")).unwrap();
        let mut pressure = Pressure::default();
        let mut rose = |total: u64| {
            let line = |kind| format!("{kind} avg10=0.00 avg60=0.00 avg300=0.00 total={total}\n");
            let text = line("some") + &line("full");
            fs::write(dir.path().join("proc/pressure/io"), text).unwrap();
            pressure.rose(dir.path())
        };
        assert!(rose(1000) && !rose(1000) && rose(5_001_000));
        fs::remove_file(dir.path().join("proc/pressure/io")).unwrap();
        assert!(pressure.rose(dir.path()));
    }
}
