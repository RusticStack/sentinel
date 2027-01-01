//! What memory there is for jobs, what was promised of it, and what is left for a machine that is no job's: the build of a
//! snapshot, an activation, the build or the change of a Windows image.
//!
//! A machine's memory fills slowly, so what the kernel calls available was promised to jobs long before. What counts is
//! what every accepted job may take, against the smallest limit of the cgroups the jobs are in.

use std::{
    fmt, fs,
    path::{Component, Path, PathBuf},
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use crate::{memory, microvm::windows::change_takes};

const CGROUPS: &str = "sys/fs/cgroup";
/// The unit of a command that builds a Windows image: a process of its own, which promises nothing here.
pub(crate) const IMAGE_BUILD: &str = "sentinel-windows-build";
/// Cgroups that are looked at for what jobs use.
const MAX_LOOKED_AT: usize = 4096;

/// The limits of the kernel for the jobs of this account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The memory of the machine, or the smallest limit if that is less.
    pub bytes: u64,
    /// The file with that limit.
    pub by: Option<PathBuf>,
    jobs: PathBuf,
    own: Option<PathBuf>,
    /// What the change of an image takes, which is a command of its own as well, but has machines like those of jobs.
    change: u64,
}

impl Bound {
    /// Of this machine and account.
    pub fn here() -> Bound {
        Bound::read(Path::new("/"), rustix::process::geteuid().as_raw())
    }

    /// The same, with what a change of an image takes beside the worker whose data is in `data`.
    pub(crate) fn beside(data: &Path) -> Bound {
        Bound::here().with_change(data)
    }

    fn with_change(mut self, data: &Path) -> Bound {
        self.change = change_takes(data, |scope| self.scope_limit(scope).is_some());
        self
    }

    /// `root` is what has the kernel's `proc` and `sys`.
    fn read(root: &Path, uid: u32) -> Bound {
        let top = root.join(CGROUPS);
        let own = own_cgroup(root);
        let account = top.join(format!("user.slice/user-{uid}.slice"));
        // Scopes of the account's own systemd are there whatever unit the worker is in, and so its unit's limit is not
        // theirs. Without that systemd they are beside the worker, and in a container at the top of what it sees.
        let jobs = if account.is_dir() {
            account.join(format!("user@{uid}.service"))
        } else {
            let beside = own.as_deref().and_then(Path::parent);
            beside.map_or_else(|| top.clone(), Path::to_owned)
        };
        let mut bytes = meminfo(root, "MemTotal:").unwrap_or(1 << 30);
        let mut by = None;
        for cgroup in jobs.ancestors().take_while(|at| at.starts_with(&top)) {
            for name in ["memory.max", "memory.high"] {
                let file = cgroup.join(name);
                if let Some(limit) = number(&file).filter(|limit| *limit < bytes) {
                    bytes = limit;
                    by = Some(file);
                }
            }
        }
        Bound {
            bytes,
            by,
            jobs,
            own,
            change: 0,
        }
    }

    /// What of it jobs are offered. The rest is for what runs beside them in the same cgroups, or on the machine.
    pub fn for_jobs(&self) -> u64 {
        let reserve = (self.bytes / 8).clamp(512 << 20, 2 << 30);
        self.bytes.saturating_sub(reserve).max(256 << 20)
    }

    fn scope_limit(&self, scope: &str) -> Option<u64> {
        ["app.slice", ""]
            .iter()
            .find_map(|slice| number(&self.jobs.join(slice).join(scope).join("memory.max")))
    }

    /// What the build or the change of a Windows image may take that runs now.
    fn image_build(&self) -> u64 {
        let build = self.scope_limit(&format!("{IMAGE_BUILD}.scope"));
        build.unwrap_or(0).saturating_add(self.change)
    }

    /// What the jobs have and may have by their own limits.
    fn of_jobs(&self) -> Held {
        let mut held = Held::default();
        let mut left = vec![self.jobs.clone()];
        for _ in 0..MAX_LOOKED_AT {
            let Some(cgroup) = left.pop() else { break };
            let below = fs::read_dir(&cgroup).into_iter().flatten().flatten();
            for child in below.filter(|e| e.file_type().is_ok_and(|kind| kind.is_dir())) {
                let child = child.path();
                if self.own.as_ref() == Some(&child) {
                    continue;
                }
                let Some(limit) = number(&child.join("memory.max")) else {
                    left.push(child);
                    continue;
                };
                let stat = fs::read_to_string(child.join("memory.stat")).unwrap_or_default();
                held.used = held.used.saturating_add(memory::needed(&stat));
                held.most = held.most.saturating_add(limit);
            }
        }
        held
    }
}

/// As the worker's log and `--check` say it.
impl fmt::Display for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mib = |bytes| bytes >> 20;
        write!(f, "{} MiB for jobs, of ", mib(self.for_jobs()))?;
        match &self.by {
            Some(file) => write!(
                f,
                "the {} MiB that {} allows",
                mib(self.bytes),
                file.display()
            ),
            None => write!(f, "the {} MiB of this machine", mib(self.bytes)),
        }
    }
}

#[derive(Debug, Default)]
struct Held {
    used: u64,
    most: u64,
}

fn own_cgroup(root: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(root.join("proc/self/cgroup")).ok()?;
    let path = text.lines().find_map(|line| line.strip_prefix("0::/"))?;
    let path = Path::new(path);
    // One outside what this process sees starts with `..`.
    let inside = path.components().all(|c| matches!(c, Component::Normal(_)));
    (inside && !path.as_os_str().is_empty()).then(|| root.join(CGROUPS).join(path))
}

/// `None` for `max` and where there is no such file.
fn number(file: &Path) -> Option<u64> {
    fs::read_to_string(file).ok()?.trim().parse().ok()
}

fn meminfo(root: &Path, name: &str) -> Option<u64> {
    let info = fs::read_to_string(root.join("proc/meminfo")).ok()?;
    let line = info.lines().find_map(|line| line.strip_prefix(name))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

#[derive(Debug, Default)]
struct Ledger {
    jobs: u64,
    /// Machines that end as soon as a job needs their memory.
    yielding: u64,
    /// Machines that have to come to their end.
    fixed: u64,
    /// Changes with everything above, and when somebody asks for another look.
    turn: u64,
}

impl Ledger {
    fn all(&self) -> u64 {
        let others = self.yielding.saturating_add(self.fixed);
        self.jobs.saturating_add(others)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Room {
    ledger: Mutex<Ledger>,
    changed: Condvar,
}

/// The one of this process.
pub(crate) static ROOM: Room = Room::new();

/// What an accepted job may take, until it is gone.
#[derive(Debug)]
pub(crate) struct Promise {
    room: &'static Room,
    bytes: u64,
}

/// What a machine takes that is no job's, until it is gone.
#[derive(Debug)]
pub(crate) struct Spare {
    room: &'static Room,
    bytes: u64,
    fixed: bool,
}

/// Which [`Spare`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ends {
    ForJobs,
    ByItself,
}

impl Room {
    const fn new() -> Room {
        Room {
            ledger: Mutex::new(Ledger {
                jobs: 0,
                yielding: 0,
                fixed: 0,
                turn: 0,
            }),
            changed: Condvar::new(),
        }
    }

    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change<T>(&self, change: impl FnOnce(&mut Ledger) -> T) -> T {
        let mut ledger = self.ledger();
        ledger.turn = ledger.turn.wrapping_add(1);
        let changed = change(&mut ledger);
        drop(ledger);
        self.changed.notify_all();
        changed
    }

    /// For a job that the controller has given this worker. It is refused only beside a machine that has to come to its
    /// end, or the build of an image that may take `build` bytes: until the next session says that there is less, the
    /// controller counts with what those have.
    pub fn promise(
        &'static self,
        bytes: u64,
        build: u64,
        bound: impl FnOnce() -> Bound,
    ) -> Option<Promise> {
        self.change(|ledger| {
            let beside = ledger.fixed.saturating_add(build);
            let all = ledger.jobs.saturating_add(beside).saturating_add(bytes);
            if beside > 0 && all > bound().for_jobs() {
                return None;
            }
            ledger.jobs = ledger.jobs.saturating_add(bytes);
            Some(Promise { room: self, bytes })
        })
    }

    /// Memory for a machine that is no job's, or why there is none now.
    pub fn spare(
        &'static self,
        bytes: u64,
        ends: Ends,
        bound: &Bound,
        available: Option<u64>,
    ) -> Result<Spare, Short> {
        let build = bound.image_build();
        let used = bound.of_jobs().used;
        self.change(|ledger| {
            let promised = ledger.all().saturating_add(build);
            short(bytes, promised, used, bound, available)?;
            let fixed = ends == Ends::ByItself;
            let sum = match fixed {
                true => &mut ledger.fixed,
                false => &mut ledger.yielding,
            };
            *sum = sum.saturating_add(bytes);
            Ok(Spare {
                room: self,
                bytes,
                fixed,
            })
        })
    }

    /// Why there is no memory now for a machine that ends for jobs.
    pub fn short(&self, bytes: u64, bound: &Bound, available: Option<u64>) -> Option<Short> {
        let promised = self.ledger().all().saturating_add(bound.image_build());
        short(bytes, promised, bound.of_jobs().used, bound, available).err()
    }

    /// Whether the jobs may need what a machine has that ends for them, or the build of an image.
    pub fn is_overdrawn(&self, bound: &Bound) -> bool {
        let build = bound.image_build();
        let ledger = self.ledger();
        let all = ledger.all().saturating_add(build);
        (ledger.yielding > 0 || build > 0) && all > bound.for_jobs()
    }

    pub fn turn(&self) -> u64 {
        self.ledger().turn
    }

    /// Has whoever waits look again.
    pub fn wake(&self) {
        self.change(|_| ());
    }

    /// Waits until something has changed since `turn`, at most for `limit`.
    pub fn wait(&self, turn: u64, limit: Duration) {
        drop(
            self.changed
                .wait_timeout_while(self.ledger(), limit, |ledger| ledger.turn == turn),
        );
    }
}

impl Promise {
    /// Once it is known how the job runs.
    pub fn becomes(&mut self, bytes: u64) {
        if bytes != self.bytes {
            self.room.change(|ledger| {
                ledger.jobs = ledger.jobs.saturating_sub(self.bytes).saturating_add(bytes);
            });
            self.bytes = bytes;
        }
    }
}

impl Drop for Promise {
    fn drop(&mut self) {
        self.room
            .change(|ledger| ledger.jobs = ledger.jobs.saturating_sub(self.bytes));
    }
}

impl Drop for Spare {
    fn drop(&mut self) {
        self.room.change(|ledger| {
            let sum = match self.fixed {
                true => &mut ledger.fixed,
                false => &mut ledger.yielding,
            };
            *sum = sum.saturating_sub(self.bytes);
        });
    }
}

/// Why there is no memory now, for a machine that is no job's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Short {
    bytes: u64,
    left: u64,
}

impl fmt::Display for Short {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Short { bytes, left } = self;
        write!(
            f,
            "it takes {} MiB of memory, and the jobs of this worker leave {}",
            bytes.div_ceil(1 << 20),
            left >> 20
        )
    }
}

/// What lies idle on this machine, whoever it was promised to.
pub(crate) fn available() -> Option<u64> {
    meminfo(Path::new("/"), "MemAvailable:")
}

/// For a process that promises nothing here, beside a worker: what jobs run now counts by their own limits.
pub(crate) fn beside_worker(bytes: u64) -> Result<(), Short> {
    beside(&Bound::here(), bytes, available())
}

fn beside(bound: &Bound, bytes: u64, available: Option<u64>) -> Result<(), Short> {
    let Held { used, most } = bound.of_jobs();
    short(bytes, most, used, bound, available)
}

/// Whether `bytes` fit beside what was promised, of which `used` is in use.
fn short(
    bytes: u64,
    promised: u64,
    used: u64,
    bound: &Bound,
    available: Option<u64>,
) -> Result<(), Short> {
    let left = bound.for_jobs().saturating_sub(promised);
    // Others on the machine may have taken what nobody here was promised.
    let to_come = promised.saturating_sub(used);
    let idle = available.map_or(u64::MAX, |bytes| bytes.saturating_sub(to_come));
    let left = left.min(idle);
    match left < bytes {
        true => Err(Short { bytes, left }),
        false => Ok(()),
    }
}

/// Whether an image is being built or changed beside the worker whose data is in `data`, and what that may take.
pub(crate) fn image_build(data: &Path) -> u64 {
    Bound::beside(data).image_build()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;
    const ACCOUNT: &str = "sys/fs/cgroup/user.slice/user-1000.slice";
    const MANAGER: &str = "sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service";

    /// The kernel's files as they are on a machine with 124 GiB whose account is held to 48.
    struct Kernel(tempfile::TempDir);

    impl Kernel {
        fn new() -> Kernel {
            let kernel = Kernel(tempfile::tempdir().unwrap());
            kernel.put("proc/meminfo", "MemTotal:       130023424 kB\n");
            kernel.put(
                "proc/self/cgroup",
                "0::/system.slice/sentinel-worker.service\n",
            );
            kernel.put(
                "sys/fs/cgroup/system.slice/sentinel-worker.service/memory.max",
                "1073741824\n",
            );
            kernel.put(&format!("{ACCOUNT}/memory.max"), "51539607552\n");
            kernel.put(&format!("{ACCOUNT}/memory.high"), "max\n");
            kernel.put(&format!("{MANAGER}/memory.max"), "max\n");
            kernel
        }

        fn put(&self, file: &str, text: &str) {
            let file = self.0.path().join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }

        fn job(&self, name: &str, max: u64, used: u64) {
            let scope = format!("{MANAGER}/app.slice/{name}.scope");
            self.put(&format!("{scope}/memory.max"), &format!("{max}\n"));
            self.put(
                &format!("{scope}/memory.stat"),
                &format!("anon 0\nshmem {used}\nfile {}\n", used + GIB),
            );
        }

        fn bound(&self) -> Bound {
            Bound::read(self.0.path(), 1000)
        }
    }

    fn room() -> &'static Room {
        Box::leak(Box::default())
    }

    #[test]
    fn the_smallest_limit_above_the_jobs_counts_and_the_units_own_does_not() {
        let kernel = Kernel::new();
        let bound = kernel.bound();
        assert_eq!((bound.bytes, bound.for_jobs()), (48 * GIB, 46 * GIB));
        let told = bound.to_string();
        assert!(
            told.starts_with("47104 MiB for jobs, of the 49152 MiB that /")
                && told.ends_with("user-1000.slice/memory.max allows"),
            "{told}"
        );

        kernel.put(&format!("{ACCOUNT}/memory.high"), "42949672960\n");
        assert_eq!(kernel.bound().bytes, 40 * GIB);
        kernel.put("sys/fs/cgroup/user.slice/memory.max", "34359738368\n");
        assert_eq!(kernel.bound().bytes, 32 * GIB);
        kernel.put(&format!("{MANAGER}/memory.max"), "17179869184\n");
        assert_eq!(kernel.bound().bytes, 16 * GIB);
    }

    #[test]
    fn without_a_limit_it_is_the_memory_of_the_machine() {
        let kernel = Kernel::new();
        kernel.put(&format!("{ACCOUNT}/memory.max"), "max\n");
        let bound = kernel.bound();
        assert_eq!((bound.bytes, &bound.by), (124 * GIB, &None));
        assert_eq!(
            bound.to_string(),
            "124928 MiB for jobs, of the 126976 MiB of this machine"
        );
        // Another account's.
        assert_eq!(Bound::read(kernel.0.path(), 1001).bytes, 124 * GIB);
    }

    #[test]
    fn in_a_container_its_own_limit_counts() {
        let kernel = Kernel(tempfile::tempdir().unwrap());
        kernel.put("proc/meminfo", "MemTotal:       130023424 kB\n");
        kernel.put("sys/fs/cgroup/memory.max", "4294967296\n");
        for own in ["0::/\n", "0::/sentinel\n", "0::/../outside\n"] {
            kernel.put("proc/self/cgroup", own);
            let bound = kernel.bound();
            assert_eq!(bound.bytes, 4 * GIB, "{own}");
            assert_eq!(bound.for_jobs(), 4 * GIB - 512 * (1 << 20));
        }
    }

    /// What ended the machines of jobs: 51 GiB in scopes, and a limit of 48.
    #[test]
    fn a_machine_that_is_no_jobs_takes_nothing_that_accepted_jobs_may_still_need() {
        let kernel = Kernel::new();
        let room = room();
        let bound = || kernel.bound();
        let of = |gib: u64| sentinel_protocol::microvm::reserved_bytes(gib * GIB);
        let mut jobs: Vec<Promise> = [16, 8, 8]
            .iter()
            .map(|gib| room.promise(of(*gib), 0, bound).unwrap())
            .collect();
        // They have hardly begun, so the kernel calls nearly all of the machine available.
        let available = Some(120 * GIB);
        let short = room.spare(of(16), Ends::ForJobs, &bound(), available);
        let why = short.unwrap_err().to_string();
        assert!(why.starts_with("it takes 17"), "{why}");
        assert!(!room.is_overdrawn(&bound()));

        drop(jobs.pop());
        drop(jobs.pop());
        let build = room
            .spare(of(16), Ends::ForJobs, &bound(), available)
            .unwrap();
        assert!(!room.is_overdrawn(&bound()));
        // A job that comes now is taken, and the build is what has to go.
        jobs.push(room.promise(of(16), 0, bound).unwrap());
        assert!(room.is_overdrawn(&bound()));
        drop(build);
        assert!(!room.is_overdrawn(&bound()));
    }

    #[test]
    fn a_job_is_not_taken_beside_a_machine_that_has_to_come_to_its_end() {
        let kernel = Kernel::new();
        let room = room();
        let bound = || kernel.bound();
        let activation = room.spare(6 * GIB, Ends::ByItself, &bound(), None).unwrap();
        let job = room.promise(40 * GIB, 0, bound).unwrap();
        assert!(room.promise(GIB, 0, bound).is_none());
        assert!(!room.is_overdrawn(&bound()), "nothing here would give way");
        drop(activation);
        // The controller says what fits; only such a machine is unknown to it.
        assert!(room.promise(GIB, 0, || unreachable!()).is_some());
        assert!(room.promise(GIB, 9 * GIB, bound).is_none());
        drop(job);
    }

    #[test]
    fn what_jobs_have_not_used_yet_is_not_idle() {
        let kernel = Kernel::new();
        kernel.put(&format!("{ACCOUNT}/memory.max"), "max\n");
        let room = room();
        let _job = room.promise(20 * GIB, 0, || kernel.bound()).unwrap();
        kernel.job("sentinel-vm", 20 * GIB, 5 * GIB);
        // Somebody else has most of the machine: 15 GiB of these 18 are the job's.
        let spare = |gib| room.spare(gib * GIB, Ends::ForJobs, &kernel.bound(), Some(18 * GIB));
        assert!(spare(4).is_err());
        assert!(spare(3).is_ok());
    }

    #[test]
    fn a_job_that_turns_out_smaller_gives_the_rest_back_and_wakes_who_waits() {
        let kernel = Kernel::new();
        let room = room();
        let mut job = room.promise(40 * GIB, 0, || kernel.bound()).unwrap();
        let spare = || room.spare(20 * GIB, Ends::ForJobs, &kernel.bound(), None);
        assert!(spare().is_err());
        let turn = room.turn();
        std::thread::scope(|scope| {
            let waits = scope.spawn(move || {
                let began = std::time::Instant::now();
                room.wait(turn, Duration::from_secs(60));
                began.elapsed()
            });
            job.becomes(20 * GIB);
            assert!(waits.join().unwrap() < Duration::from_secs(30));
        });
        assert!(spare().is_ok());
    }

    #[test]
    fn the_build_of_an_image_counts_while_it_runs_and_looks_at_the_jobs_before() {
        let kernel = Kernel::new();
        kernel.job("sentinel-vm-a", 30 * GIB, GIB);
        assert!(beside(&kernel.bound(), 9 * GIB, Some(100 * GIB)).is_ok());
        assert!(beside(&kernel.bound(), 9 * GIB, Some(30 * GIB)).is_err());
        kernel.job("sentinel-vm-b", 8 * GIB, GIB);
        assert!(beside(&kernel.bound(), 9 * GIB, Some(100 * GIB)).is_err());

        let room = room();
        kernel.job(IMAGE_BUILD, 9 * GIB, GIB);
        let job = room.promise(30 * GIB, 0, || kernel.bound()).unwrap();
        assert!(!room.is_overdrawn(&kernel.bound()));
        let snapshot = room.spare(8 * GIB, Ends::ForJobs, &kernel.bound(), None);
        assert!(snapshot.is_err());
        let _another = room.promise(8 * GIB, 0, || kernel.bound()).unwrap();
        assert!(room.is_overdrawn(&kernel.bound()));
        drop(job);
    }

    #[test]
    fn a_change_of_an_image_counts_until_its_command_and_its_machine_are_gone() {
        let kernel = Kernel::new();
        let data = tempfile::tempdir().unwrap();
        let work = data.path().join("microvm/windows/.build");
        fs::create_dir_all(&work).unwrap();
        let bound = || kernel.bound().with_change(data.path());
        assert_eq!(bound().image_build(), 0);

        let command = fs::File::create(work.join("memory")).unwrap();
        fs::write(work.join("memory"), (6 * GIB).to_string()).unwrap();
        command.lock().unwrap();
        assert_eq!(bound().image_build(), 6 * GIB, "before its first machine");
        let room = room();
        let job = room
            .promise(40 * GIB, bound().image_build(), bound)
            .unwrap();
        assert!(room.promise(GIB, bound().image_build(), bound).is_none());
        assert!(!room.is_overdrawn(&bound()));
        // One that was accepted before the change began.
        let _before = room.promise(GIB, 0, bound).unwrap();
        assert!(room.is_overdrawn(&bound()));
        drop(job);
        assert!(!room.is_overdrawn(&bound()));
        // Its machine is not counted a second time.
        let attempt = sentinel_core::AttemptId::new();
        let scope = crate::microvm::scope_name(data.path(), attempt);
        fs::write(work.join("machine"), attempt.to_string()).unwrap();
        kernel.job(scope.trim_suffix(".scope"), 6 * GIB, GIB);
        assert_eq!(bound().image_build(), 6 * GIB);

        drop(command);
        assert_eq!(bound().image_build(), 6 * GIB, "its machine is left");
        let cgroup = format!("{MANAGER}/app.slice/{scope}");
        fs::remove_dir_all(kernel.0.path().join(cgroup)).unwrap();
        assert_eq!(bound().image_build(), 0);
    }

    #[test]
    fn this_machine_has_memory() {
        let bound = Bound::here();
        assert!(bound.bytes >= 256 << 20 && bound.for_jobs() <= bound.bytes.max(256 << 20));
        assert!(available().unwrap() > 1 << 20);
    }
}
