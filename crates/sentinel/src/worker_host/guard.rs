//! Lifts the limit on writes while somebody waits behind it for too long.
//!
//! What a job in a container writes with direct I/O queues at the limit without a bound. An fsync behind it cannot be
//! ended, and a kernel with `kernel.hung_task_panic` restarts the machine after `kernel.hung_task_timeout_secs`. Without
//! the limit the queue is on the disk in seconds.
//!
//! A lift too many costs a minute without the limit, one too few a restart of everything on the machine.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    sync::mpsc,
    time::{Duration, Instant},
};

use super::ACCOUNT;
use crate::host::{self, Failure, Host, Layout, Result, disk, must};

/// How long the limit stays away, and how long the end of the guard waits for the queue.
const LIFTED: Duration = Duration::from_secs(60);
/// It stays away for as long as the wait that it was lifted for: a slow disk needs more than a minute for a long queue.
const LONGEST: Duration = Duration::from_secs(180);
const MOMENT: Duration = Duration::from_secs(2);
/// This many lifts in an hour are no accident.
const OFTEN: usize = 3;
const HOUR: Duration = Duration::from_secs(3600);

/// Starts the guard, or a new one in place of an older release's, where the kernel makes one necessary.
pub fn start(layout: &Layout, host: &mut dyn Host, waiting: &disk::Waiting) -> Result<()> {
    host.run(&["systemctl", "stop", disk::GUARD]);
    if waiting.patience().is_none() || matches!(waiting.limits(host), Ok([None, None])) {
        return Ok(());
    }
    // systemd-run takes the value for quoted words, in which a backslash stands for the next character.
    let mount = mount(layout, host)?.replace('\\', r"\\");
    let program = layout.prefix.join("current/sentinel").display().to_string();
    must(
        host,
        &[
            "systemd-run",
            "--quiet",
            "--collect",
            &format!("--unit={}", disk::GUARD),
            "--description=Lifts the write limit of the Sentinel worker while somebody waits behind it for too long",
            &format!("--property=BindsTo={mount}"),
            &format!("--property=After={mount}"),
            "--property=Restart=on-failure",
            "--property=RestartSec=2",
            "--property=StartLimitIntervalSec=0",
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

/// Runs until it is told to end.
pub fn run(layout: &Layout, host: &mut dyn Host) -> Result<()> {
    if !host.is_root() {
        return Err(Failure::refused("run it as root, for example with sudo"));
    }
    let uid = host::ids(host, ACCOUNT)?.uid;
    let (told, end) = mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = told.send(());
    })
    .map_err(|error| Failure::failed(format!("cannot wait for signals: {error}")))?;
    let Some(waiting) = disk::Waiting::at(&layout.data, uid) else {
        return Ok(());
    };
    let Some(patience) = waiting.patience() else {
        return Ok(());
    };
    let mount = mount(layout, host)?;
    let mut guard = Guard::new(waiting, patience);
    // One that was killed may have left the limit lifted.
    guard.set(host);
    guard.meet(Instant::now(), waits(&layout.root));
    let mut pressure = Pressure::new(&layout.root, guard.look);
    loop {
        if pressure.rose(&layout.root) || guard.is_busy() {
            guard.look(host, Instant::now(), waits(&layout.root));
        }
        if end.recv_timeout(guard.look).is_ok() {
            break;
        }
    }
    let began = Instant::now();
    while guard.drains(began, Instant::now(), waits(&layout.root)) {
        std::thread::sleep(Duration::from_secs(1));
    }
    // What is left has to reach a disk that is about to go.
    if goes(host, &mount) {
        guard.put([None; 2]);
    } else {
        guard.set(host);
    }
    Ok(())
}

fn mount(layout: &Layout, host: &mut dyn Host) -> Result<String> {
    let data = layout.data.display().to_string();
    let unit = must(host, &["systemd-escape", "--path", "--suffix=mount", &data])?;
    Ok(unit.trim().to_owned())
}

/// Whether systemd is taking the mount away, as when the machine goes down.
fn goes(host: &mut dyn Host, mount: &str) -> bool {
    let jobs = host
        .run(&["systemctl", "list-jobs", "--no-legend", "--plain"])
        .out;
    jobs.lines()
        .any(|job| job.split_whitespace().skip(1).take(2).eq([mount, "stop"]))
}

/// A thread in one uninterruptible wait. Another wait of the same thread has other switches, as for the kernel's own check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Wait {
    thread: u32,
    started: u64,
    switches: [u64; 2],
    name: String,
}

struct Guard {
    waiting: disk::Waiting,
    /// Between two looks.
    look: Duration,
    /// How long somebody may wait before the limit goes.
    long: Duration,
    /// Every wait from its beginning.
    since: HashMap<Wait, Instant>,
    /// They did not get on without the limit, so they wait for something else.
    others: HashSet<Wait>,
    lifted: Option<Instant>,
    /// The limit could not be set yet.
    owed: bool,
    /// Those of the last hour.
    lifts: Vec<Instant>,
    /// What every group had written when the limit went.
    written: HashMap<String, u64>,
}

impl Guard {
    /// For a kernel that restarts the machine after `patience` seconds.
    fn new(waiting: disk::Waiting, patience: u64) -> Self {
        // What waits has to reach the disk in the rest of the time.
        let long = Duration::from_secs(patience)
            .div_f64(3.0)
            .min(Duration::from_secs(40));
        Self {
            waiting,
            look: (long / 8).clamp(Duration::from_millis(500), Duration::from_secs(5)),
            long,
            since: HashMap::new(),
            others: HashSet::new(),
            lifted: None,
            owed: false,
            lifts: Vec::new(),
            written: HashMap::new(),
        }
    }

    fn is_busy(&self) -> bool {
        self.lifted.is_some() || self.owed || !self.since.is_empty()
    }

    /// Sets the limit that systemd was told. An error is said and the next look tries again: nothing may end the guard.
    fn set(&mut self, host: &mut dyn Host) {
        match self.waiting.limits(host) {
            Ok(limits) => {
                self.owed = false;
                self.put(limits);
            }
            Err(failure) => {
                self.owed = true;
                eprintln!(
                    "<3>the limit on writes is not set: {}",
                    failure.message.trim()
                );
            }
        }
    }

    fn put(&self, limits: [Option<u64>; 2]) {
        if let Err(error) = self.waiting.limit(limits) {
            eprintln!("<3>{}", error.message);
        }
    }

    fn seen(&mut self, now: Instant, waits: Vec<Wait>) {
        self.since = waits
            .into_iter()
            .map(|wait| {
                let since = *self.since.get(&wait).unwrap_or(&now);
                (wait, since)
            })
            .collect();
        self.others.retain(|wait| self.since.contains_key(wait));
    }

    /// Those who wait already when the guard starts. Nobody knows since when, so they get two looks and no more.
    fn meet(&mut self, now: Instant, waits: Vec<Wait>) {
        let long_ago = now.checked_sub(self.long - 2 * self.look).unwrap_or(now);
        self.seen(long_ago, waits);
    }

    fn look(&mut self, host: &mut dyn Host, now: Instant, waits: Vec<Wait>) {
        self.seen(now, waits);
        if let Some(lifted) = self.lifted {
            let still = (self.since.iter())
                .filter(|(wait, since)| **since <= lifted && !self.others.contains(*wait));
            let still: Vec<_> = still.map(|(wait, _)| wait.clone()).collect();
            if now - lifted < if still.is_empty() { LIFTED } else { LONGEST } {
                // systemd sets the limit again whenever it is told anything about the group.
                self.put([None; 2]);
                return;
            }
            // They wait for something else.
            self.others.extend(still);
            self.lifted = None;
            self.set(host);
            self.tell(now);
            return;
        }
        if self.owed {
            self.set(host);
        }
        let longest = self
            .since
            .iter()
            .filter(|(wait, _)| !self.others.contains(*wait))
            .min_by_key(|(_, since)| **since);
        if let Some((wait, since)) = longest
            && now - *since >= self.long
        {
            self.put([None; 2]);
            eprintln!(
                "<3>THE LIMIT ON WRITES IS OFF for {} s or as long as this lasts: {} ({}) waits for too long without a break, and nothing else ends that",
                LIFTED.as_secs(),
                wait.name.escape_debug(),
                wait.thread
            );
            self.lifted = Some(now);
            self.lifts.retain(|lift| now - *lift < HOUR);
            self.lifts.push(now);
            self.written = self.written();
        }
    }

    /// Whether the end has to wait for what is behind the limit, which it takes away for that.
    fn drains(&mut self, began: Instant, now: Instant, waits: Vec<Wait>) -> bool {
        self.seen(now, waits);
        let longest = self
            .since
            .iter()
            .filter(|(wait, _)| !self.others.contains(*wait))
            .map(|(_, since)| now - *since)
            .max();
        let Some(longest) = longest else {
            return false;
        };
        if now - began >= LIFTED || self.waiting.device().is_none() {
            return false;
        }
        // On a busy machine somebody always waits for a moment.
        if longest < MOMENT {
            return now - began <= MOMENT;
        }
        self.put([None; 2]);
        true
    }

    /// Says that the limit is back and whose writes the disk got meanwhile.
    fn tell(&self, now: Instant) {
        let most = self
            .written()
            .into_iter()
            .map(|(group, bytes)| {
                let before = self.written.get(&group).copied().unwrap_or(0);
                (bytes.saturating_sub(before), group)
            })
            .max()
            .filter(|(bytes, _)| *bytes > 0)
            .map_or_default(|(bytes, group)| {
                format!(
                    "; most of it, {} MB, was written by {group}",
                    bytes / 1_000_000
                )
            });
        eprintln!("<4>the limit on writes is back{most}");
        let often = self.lifts.iter().filter(|lift| now - **lift < HOUR).count();
        if often > OFTEN {
            let text = format!(
                "the limit on writes had to be lifted {often} times within an hour, because jobs queued more than it lets through{most}\n"
            );
            eprintln!("<3>{}", text.trim_end());
            let path = self.waiting.root.join(disk::OFTEN);
            if let Err(error) = host::replace(&path, text.as_bytes(), 0o644) {
                eprintln!("<4>{}", error.message);
            }
        }
    }

    /// The bytes each group of the worker's account has written to the disk, for the groups with processes.
    fn written(&self) -> HashMap<String, u64> {
        let mut found = HashMap::new();
        let Some(device) = self.waiting.device() else {
            return found;
        };
        let [top, _] = self.waiting.groups();
        let mut open = vec![top.clone()];
        while let Some(group) = open.pop() {
            let inside = fs::read_dir(&group).into_iter().flatten().flatten();
            let inside: Vec<_> = inside
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path())
                .collect();
            if inside.is_empty()
                && let Ok(text) = fs::read_to_string(group.join("io.stat"))
                && let Some(bytes) = bytes_written(&text, &device)
            {
                let name = group.strip_prefix(&top).unwrap_or(&group);
                found.insert(name.display().to_string(), bytes);
            }
            open.extend(inside);
        }
        found
    }
}

fn bytes_written(io_stat: &str, device: &str) -> Option<u64> {
    let line = io_stat
        .lines()
        .find_map(|line| line.strip_prefix(device)?.strip_prefix(' '))?;
    line.split(' ')
        .find_map(|word| word.strip_prefix("wbytes="))?
        .parse()
        .ok()
}

/// How long anything has waited for any disk. While that does not grow nobody has to be looked for.
struct Pressure {
    last: Option<u64>,
    /// What a single wait adds between two looks, with room to spare: it counts for as much as one busy processor.
    one: u64,
}

impl Pressure {
    fn new(root: &Path, look: Duration) -> Self {
        // Not those this process may use: a quota lowers that number.
        let stat = fs::read_to_string(root.join("proc/stat")).unwrap_or_default();
        let processors = stat.lines().filter(|line| line.starts_with("cpu")).count();
        Self {
            last: None,
            one: look.as_micros() as u64 / processors.max(2) as u64 / 4,
        }
    }

    fn rose(&mut self, root: &Path) -> bool {
        let text = fs::read_to_string(root.join("proc/pressure/io")).unwrap_or_default();
        let total = text
            .lines()
            .next()
            .and_then(|some| some.rsplit_once("total=")?.1.parse::<u64>().ok());
        let Some(total) = total else {
            // This kernel does not measure it.
            return true;
        };
        self.last
            .replace(total)
            .is_none_or(|last| total.saturating_sub(last) > self.one)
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
    // Whoever waits for its child of a vfork can be ended, and the kernel does not count it, but it looks the same.
    if fs::read_to_string(task.join("wchan")).is_ok_and(|place| place.trim() == "kernel_clone") {
        return None;
    }
    let status = String::from_utf8_lossy_owned(fs::read(task.join("status")).ok()?);
    let count = |key: &str| {
        let value = status.lines().find_map(|line| line.strip_prefix(key))?;
        value.trim().parse().ok()
    };
    Some(Wait {
        thread,
        // The state is field 3 of proc_pid_stat(5), the start field 22.
        started: rest.split(' ').nth(19)?.parse().ok()?,
        switches: [
            count("voluntary_ctxt_switches:")?,
            count("nonvoluntary_ctxt_switches:")?,
        ],
        name: head.split_once('(')?.1.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, rc::Rc};

    use super::*;
    use crate::host::testing::Fake;

    const SLICE: &str = "sys/fs/cgroup/user.slice/user-998.slice";
    const LIMITED: &str = "7:3 wbps=100000000";

    struct Machine {
        dir: tempfile::TempDir,
        device: Rc<RefCell<Option<&'static str>>>,
        host: Fake,
        guard: Guard,
        start: Instant,
    }

    impl Machine {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for path in [SLICE, "run", "sys/class/block/loop3"] {
                fs::create_dir_all(dir.path().join(path)).unwrap();
            }
            fs::write(dir.path().join("sys/class/block/loop3/dev"), "7:3\n").unwrap();
            let device = Rc::new(RefCell::new(Some("7:3")));
            let host = Fake::default().answer(
                "systemctl show --property=IOWriteBandwidthMax user-998.slice",
                true,
                "IOWriteBandwidthMax=/dev/loop3 100000000\n",
            );
            let guard = Self::guard(dir.path(), &device);
            let start = Instant::now();
            Self {
                dir,
                device,
                host,
                guard,
                start,
            }
        }

        fn guard(root: &Path, device: &Rc<RefCell<Option<&'static str>>>) -> Guard {
            let device = Rc::clone(device);
            let find = Box::new(move || device.borrow().map(str::to_owned));
            Guard::new(disk::Waiting::of(root, 998, find), 120)
        }

        fn io_max(&self) -> String {
            fs::read_to_string(self.dir.path().join(SLICE).join("io.max")).unwrap_or_default()
        }

        /// Looks every five seconds from second `from` to before `to`, and says when the limit was off.
        fn off(&mut self, from: u64, to: u64, waits: impl Fn(u64) -> Vec<Wait>) -> Vec<u64> {
            (from..to)
                .step_by(5)
                .filter(|&at| {
                    let now = self.start + Duration::from_secs(at);
                    self.guard.look(&mut self.host, now, waits(at));
                    self.io_max() == "7:3 wbps=max"
                })
                .collect()
        }
    }

    fn one(switches: u64) -> Vec<Wait> {
        vec![Wait {
            thread: 7,
            started: 100,
            switches: [switches, 0],
            name: "dd".into(),
        }]
    }

    #[test]
    fn the_limit_goes_when_one_wait_is_long_and_comes_back_after_a_minute() {
        let mut machine = Machine::new();
        // Others wait for the disk all the time, each for a moment.
        let off = machine.off(0, 200, |at| if at < 50 { one(0) } else { one(at) });
        assert_eq!((off[0], off[off.len() - 1], off.len()), (40, 95, 12));
        assert_eq!(machine.io_max(), LIMITED);
    }

    #[test]
    fn many_short_waits_leave_the_limit_alone() {
        assert_eq!(Machine::new().off(0, 200, |at| one(at / 20)), [0; 0]);
    }

    #[test]
    fn who_does_not_get_on_without_the_limit_does_not_lift_it_again_until_it_waits_anew() {
        let mut machine = Machine::new();
        assert_eq!(machine.off(0, 400, |_| one(0)).len(), 36);
        assert_eq!(machine.off(400, 500, |_| one(1))[0], 440);
    }

    #[test]
    fn a_queue_that_a_slow_disk_takes_longer_for_than_a_minute_is_not_held_back_again() {
        let mut machine = Machine::new();
        let off = machine.off(0, 200, |at| if at < 130 { one(0) } else { one(at) });
        assert_eq!((off[0], off[off.len() - 1], off.len()), (40, 125, 18));
    }

    #[test]
    fn a_guard_starts_too_when_systemd_does_not_say_whether_there_is_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("proc/sys/kernel");
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("hung_task_panic"), "1\n").unwrap();
        fs::write(kernel.join("hung_task_timeout_secs"), "120\n").unwrap();
        let waiting = disk::Waiting::of(dir.path(), 998, Box::new(|| Some("7:3".into())));
        let mut host = Fake::default().answer("systemctl show", false, "Connection timed out\n");
        start(
            &Layout::under(dir.path(), &crate::worker_host::PRODUCT),
            &mut host,
            &waiting,
        )
        .unwrap();
        assert!(host.did("systemd-run "));
    }

    /// The command line that starts the guard where systemd-escape gives `mount`.
    fn started_with(mount: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("proc/sys/kernel");
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("hung_task_panic"), "1\n").unwrap();
        fs::write(kernel.join("hung_task_timeout_secs"), "120\n").unwrap();
        let mut machine = Machine::new();
        let waiting = disk::Waiting::of(dir.path(), 998, Box::new(|| Some("7:3".into())));
        fs::create_dir_all(dir.path().join("sys/class/block/loop3")).unwrap();
        fs::write(dir.path().join("sys/class/block/loop3/dev"), "7:3\n").unwrap();
        machine.host = machine.host.answer("systemd-escape", true, mount);
        let layout = Layout::under(dir.path(), &crate::worker_host::PRODUCT);
        start(&layout, &mut machine.host, &waiting).unwrap();
        let line = machine
            .host
            .ran
            .iter()
            .find(|line| line.starts_with("systemd-run "));
        line.expect("the guard").clone()
    }

    /// The unit of the disk can be inactive while the disk is mounted, as a oneshot is after its work: systemd refuses what is
    /// bound to one. It may also not exist, where somebody else mounts the disk.
    #[test]
    fn the_guard_is_bound_to_the_mount_and_not_to_the_unit_that_made_it() {
        let line = started_with("var-lib-sentinel\\x2dworker.mount\n");
        let mount = r"var-lib-sentinel\\x2dworker.mount";
        assert!(line.contains(&format!(
            " --property=BindsTo={mount} --property=After={mount} "
        )));
        assert!(!line.contains("disk.service"), "{line}");
    }

    /// Only systemd-run itself says how it reads its arguments. It names the unit it looked for and did not find.
    #[test]
    #[ignore = "needs the user manager of systemd"]
    fn systemd_run_reads_the_name_of_the_mount_as_it_is() {
        let run = |program: &str, args: &[&str]| {
            // A verification host gives a run another directory, without the manager.
            let runtime = format!("/run/user/{}", rustix::process::getuid().as_raw());
            let ran = std::process::Command::new(program)
                .args(args)
                .env("XDG_RUNTIME_DIR", runtime)
                .output()
                .unwrap();
            String::from_utf8_lossy_owned([ran.stdout, ran.stderr].concat())
        };
        let mount = run(
            "systemd-escape",
            &["--path", "--suffix=mount", "/var/lib/no-such-disk"],
        );
        assert_eq!(mount.trim(), r"var-lib-no\x2dsuch\x2ddisk.mount");
        let line = started_with(&mount);
        let value = |name: &str| line.split(' ').find_map(|word| word.strip_prefix(name));
        let binds = value("--property=BindsTo=").unwrap();
        assert_eq!(value("--property=After="), Some(binds));
        let said = run(
            "systemd-run",
            &[
                "--user",
                "--collect",
                &format!("--property=BindsTo={binds}"),
                "true",
            ],
        );
        assert!(
            said.contains(&format!("Unit {} not found", mount.trim())),
            "{said}"
        );
    }

    #[test]
    fn a_wait_that_began_while_the_limit_was_off_counts_from_its_beginning() {
        let mut machine = Machine::new();
        machine.off(0, 100, |at| if at < 70 { one(0) } else { one(1) });
        assert_eq!(machine.off(100, 130, |_| one(1)), [110, 115, 120, 125]);
    }

    #[test]
    fn a_limit_that_systemd_sets_again_too_early_is_lifted_again() {
        let mut machine = Machine::new();
        machine.off(0, 50, |_| one(0));
        fs::write(machine.dir.path().join(SLICE).join("io.max"), LIMITED).unwrap();
        assert_eq!(machine.off(50, 55, |_| one(0)), [50]);
    }

    #[test]
    fn a_limit_that_cannot_be_read_is_set_at_the_next_look() {
        let mut machine = Machine::new();
        machine.off(0, 100, |_| one(0));
        let answers = std::mem::take(&mut machine.host.answers);
        machine.host = Fake::default().answer("systemctl", false, "Connection timed out\n");
        assert_eq!(machine.off(100, 110, |_| Vec::new()), [100, 105]);
        assert!(machine.guard.is_busy());
        machine.host.answers = answers;
        assert_eq!(machine.off(110, 115, |_| Vec::new()), [0; 0]);
        assert_eq!(machine.io_max(), LIMITED);
    }

    #[test]
    fn a_guard_that_was_killed_is_followed_by_one_that_sets_the_limit() {
        let mut machine = Machine::new();
        assert_eq!(machine.off(0, 45, |_| one(0)), [40]);
        machine.guard = Machine::guard(machine.dir.path(), &machine.device);
        machine.guard.set(&mut machine.host);
        assert_eq!(machine.io_max(), LIMITED);
    }

    #[test]
    fn the_end_waits_for_the_queue_and_leaves_a_disk_that_is_gone_alone() {
        let mut machine = Machine::new();
        let began = machine.start;
        let at = |second| began + Duration::from_secs(second);
        assert!(machine.guard.drains(began, at(0), one(0)) && machine.io_max().is_empty());
        assert!(machine.guard.drains(began, at(2), one(0)) && machine.io_max() == "7:3 wbps=max");
        // Many short ones do not hold up the end.
        assert!(!machine.guard.drains(began, at(5), one(1)));
        assert!(!machine.guard.drains(began, at(5), Vec::new()));
        machine.guard.seen(at(5), one(2));
        assert!(!machine.guard.drains(began, at(60), one(2)));
        machine.guard.set(&mut machine.host);
        assert_eq!(machine.io_max(), LIMITED);

        *machine.device.borrow_mut() = None;
        machine.guard.seen(at(60), one(2));
        assert!(!machine.guard.drains(at(70), at(70), one(2)));
        fs::remove_file(machine.dir.path().join(SLICE).join("io.max")).unwrap();
        machine.guard.set(&mut machine.host);
        assert_eq!(machine.io_max(), "");
        // The group is gone with the last process of the account.
        *machine.device.borrow_mut() = Some("7:3");
        fs::remove_dir(machine.dir.path().join(SLICE)).unwrap();
        machine.guard.set(&mut machine.host);
    }

    #[test]
    fn who_waits_already_when_the_guard_starts_gets_two_looks() {
        let mut machine = Machine::new();
        machine
            .guard
            .meet(machine.start + Duration::from_secs(100), one(0));
        assert_eq!(machine.off(105, 120, |_| one(0)), [110, 115]);
    }

    #[test]
    fn the_disk_goes_only_when_systemd_stops_its_mount() {
        // As systemd 259 prints jobs: number, unit, kind, state.
        let jobs = |text| Fake::default().answer("systemctl list-jobs", true, text);
        assert!(goes(
            &mut jobs("1234 var-lib-x.mount stop waiting\n"),
            "var-lib-x.mount"
        ));
        assert!(!goes(
            &mut jobs("1234 var-lib-x.mount start running\n"),
            "var-lib-x.mount"
        ));
        assert!(!goes(
            &mut jobs("1234 var-lib-y.mount stop running\n"),
            "var-lib-x.mount"
        ));
        assert!(!goes(&mut jobs(""), "var-lib-x.mount"));
    }

    #[test]
    fn a_fourth_lift_within_an_hour_is_a_fault_that_names_who_wrote() {
        let mut machine = Machine::new();
        let job = machine
            .dir
            .path()
            .join(SLICE)
            .join("user@998.service/job.scope");
        fs::create_dir_all(&job).unwrap();
        let wrote = |bytes: u64| {
            let line =
                format!("259:0 rbytes=1 wbytes=2\n7:3 rbytes=0 wbytes={bytes} rios=0 wios=9\n");
            fs::write(job.join("io.stat"), line).unwrap();
        };
        let path = machine.dir.path().join(disk::OFTEN);
        for lift in 0..4 {
            assert!(!path.exists());
            wrote(lift * 8_000_000);
            machine.off(lift * 200, lift * 200 + 50, |_| one(lift));
            wrote(lift * 8_000_000 + 7_000_000);
            machine.off(lift * 200 + 50, lift * 200 + 150, |_| Vec::new());
        }
        let text = fs::read_to_string(path).unwrap();
        assert!(
            text.contains("4 times")
                && text.contains("7 MB, was written by user@998.service/job.scope"),
            "{text}"
        );
    }

    #[test]
    fn the_guard_is_faster_than_a_kernel_with_less_patience() {
        let machine = Machine::new();
        let guard = |patience| {
            let find = Box::new(|| None);
            let guard = Guard::new(disk::Waiting::of(machine.dir.path(), 998, find), patience);
            (guard.long.as_secs(), guard.look.as_millis())
        };
        assert_eq!(
            (guard(240), guard(120), guard(60), guard(6)),
            ((40, 5000), (40, 5000), (20, 2500), (2, 500))
        );
    }

    #[test]
    fn a_thread_that_waits_is_read_as_the_kernel_writes_it() {
        let dir = tempfile::tempdir().unwrap();
        for (thread, state, place) in [
            (41, "D (disk sleep)", "folio_wait_writeback"),
            (42, "S (sleeping)", "0"),
            (43, "D (disk sleep)", "kernel_clone"),
        ] {
            let task = dir.path().join(format!("proc/41/task/{thread}"));
            fs::create_dir_all(&task).unwrap();
            let letter = &state[..1];
            // The start is the 22nd field, and 9999 the one after it.
            let stat = format!(
                "{thread} (a) D (b) {letter} 1 41 41 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 5555 9999 0\n"
            );
            fs::write(task.join("stat"), stat).unwrap();
            fs::write(task.join("wchan"), place).unwrap();
            let text = format!(
                "Name:\ta) D (b\nState:\t{state}\nvoluntary_ctxt_switches:\t12\nnonvoluntary_ctxt_switches:\t3\n"
            );
            fs::write(task.join("status"), text).unwrap();
        }
        let expected = Wait {
            thread: 41,
            started: 5555,
            switches: [12, 3],
            name: "a) D (b".into(),
        };
        assert_eq!(waits(dir.path()), [expected]);
    }

    #[test]
    fn nobody_is_looked_for_while_nothing_waits_for_a_disk() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proc/pressure")).unwrap();
        fs::write(
            dir.path().join("proc/stat"),
            "cpu  1\n".to_owned() + &"cpu0 1\n".repeat(24),
        )
        .unwrap();
        let mut pressure = Pressure::new(dir.path(), Duration::from_secs(5));
        let mut rose = |total: u64| {
            let line = |kind| format!("{kind} avg10=0.00 avg60=0.00 avg300=0.00 total={total}\n");
            let text = line("some") + &line("full");
            fs::write(dir.path().join("proc/pressure/io"), text).unwrap();
            pressure.rose(dir.path())
        };
        // One wait on a machine with 24 busy processors.
        assert!(rose(1000) && !rose(1000) && rose(1000 + 5_000_000 / 24));
        fs::remove_file(dir.path().join("proc/pressure/io")).unwrap();
        assert!(pressure.rose(dir.path()));
    }
}
