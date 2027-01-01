//! The snapshots that VMs asked for, made one after the other beside the jobs. Nobody waits for one: a VM whose snapshot is
//! not there boots cold. One at a time, because each boots a guest that no job's reservation covers and writes what that
//! guest touched to the disk the jobs write to. It takes only memory that no accepted job may need, and ends for a job that
//! comes: that costs the job a moment, and waiting for the snapshot would cost it all of its making.

use std::{
    collections::VecDeque,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Condvar, PoisonError},
};

use super::*;
use crate::room::{self, Bound, Ends, ROOM, Spare};

/// Shapes that wait. One that finds no place is asked for again by the next VM that boots cold.
const MAX_WAITING: usize = 16;
/// How long whoever ends a build waits for its VM to go.
const STOP_PATIENCE: Duration = Duration::from_secs(20);
/// How long one waits for memory. It holds its images meanwhile, and the next VM that boots cold asks again.
const MEMORY_PATIENCE: Duration = Duration::from_secs(600);

/// All it takes to make one snapshot. It holds the leases of its images.
pub(super) struct Template {
    pub root: PathBuf,
    pub setup: Setup,
    pub guest: GuestImage,
    pub image_key: String,
    pub engine: Option<GuestImage>,
    pub initrd: Option<PathBuf>,
    pub limits: Limits,
    pub shape: snapshot::Shape,
    pub name: String,
    pub basis: String,
}

struct Building {
    root: PathBuf,
    name: String,
    vm: AttemptId,
    cancel: Arc<AtomicBool>,
    /// A job needs its memory: it is made again when there is some.
    again: bool,
}

struct Waiting {
    template: Template,
    since: Instant,
}

struct Builds {
    waiting: VecDeque<Waiting>,
    building: Option<Building>,
    /// Whether the thread is there. It ends with the last build.
    running: bool,
    /// It waits for memory.
    idle: bool,
}

static BUILDS: Mutex<Builds> = Mutex::new(Builds {
    waiting: VecDeque::new(),
    building: None,
    running: false,
    idle: false,
});
static ENDED: Condvar = Condvar::new();

fn builds() -> MutexGuard<'static, Builds> {
    BUILDS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Has the snapshot made, unless it is on its way already.
pub(super) fn order(template: Template) {
    let mut all = builds();
    let same = |root: &Path, name: &str| root == template.root && name == template.name;
    let known = (all.waiting.iter()).any(|w| same(&w.template.root, &w.template.name))
        || (all.building.as_ref()).is_some_and(|b| same(&b.root, &b.name));
    if !known && all.waiting.len() < MAX_WAITING {
        all.waiting.push_back(Waiting {
            template,
            since: Instant::now(),
        });
    }
    // What lies idle on the machine changes without a word, and now somebody is there to look.
    all.idle = false;
    ROOM.wake();
    if !all.running && !all.waiting.is_empty() {
        all.running = thread::Builder::new()
            .name("sentinel-snapshot".into())
            .spawn(work)
            .is_ok();
        if !all.running {
            all.waiting.clear();
        }
    }
}

fn work() {
    loop {
        // Before the look, so that no change after it is missed.
        let turn = ROOM.turn();
        let mut all = builds();
        (all.waiting).retain(|waiting| waiting.since.elapsed() < MEMORY_PATIENCE);
        let Some(oldest) = all.waiting.front().map(|waiting| waiting.since) else {
            all.running = false;
            all.idle = false;
            ENDED.notify_all();
            return;
        };
        let Some((waiting, spare)) = next(&mut all.waiting) else {
            all.idle = true;
            drop(all);
            ENDED.notify_all();
            ROOM.wait(turn, MEMORY_PATIENCE.saturating_sub(oldest.elapsed()));
            continue;
        };
        all.idle = false;
        let (name, vm, cancel) = (
            waiting.template.name.clone(),
            AttemptId::new(),
            Arc::new(AtomicBool::new(false)),
        );
        all.building = Some(Building {
            root: waiting.template.root.clone(),
            name: name.clone(),
            vm,
            cancel: Arc::clone(&cancel),
            again: false,
        });
        drop(all);
        let built = catch_unwind(AssertUnwindSafe(|| build(&waiting.template, vm, &cancel)))
            .unwrap_or_else(|_| Err(Error::Runtime("the build panicked".into())));
        if let Err(why) = built
            && !cancel.load(Ordering::Acquire)
        {
            snapshot::note_failure(&name, why.to_string());
        }
        drop(spare);
        let mut all = builds();
        if all.building.as_ref().is_some_and(|b| b.again) {
            all.waiting.push_back(waiting);
        } else {
            drop(all);
            // The template is gone, and with it the leases, before anybody is told that the build has ended.
            drop(waiting);
            all = builds();
        }
        all.building = None;
        drop(all);
        ENDED.notify_all();
    }
}

/// The first that there is memory for.
fn next(waiting: &mut VecDeque<Waiting>) -> Option<(Waiting, Spare)> {
    let bound = Bound::beside(&waiting.front()?.template.root);
    let available = room::available();
    let (at, spare) = waiting.iter().enumerate().find_map(|(at, waiting)| {
        let bytes = taken(&waiting.template.shape, &waiting.template.limits);
        let spare = ROOM.spare(bytes, Ends::ForJobs, &bound, available).ok()?;
        Some((at, spare))
    })?;
    Some((waiting.remove(at)?, spare))
}

/// What the VM that makes a snapshot may take, by its own limit.
pub(super) fn taken(shape: &snapshot::Shape, limits: &Limits) -> u64 {
    memory::reserved_bytes(shape.system.counted(limits.memory_bytes))
}

fn build(template: &Template, vm: AttemptId, cancel: &AtomicBool) -> Result<()> {
    #[cfg(test)]
    tests::hold(&template.name, cancel);
    let root = &template.root;
    // The disk was looked at when the snapshot was asked for, but others were made since.
    let disk = crate::spool::free_bytes(root);
    let written = (template.setup.monitor).expected_bytes(template.shape.mib);
    if snapshot::open(root, &template.name).is_some() || !snapshot::leaves_room(disk, written) {
        return Ok(());
    }
    let dir = vm_dir(root, vm);
    let plan = Plan {
        root,
        setup: &template.setup,
        guest: &template.guest,
        image_key: &template.image_key,
        engine: template.engine.as_ref(),
        initrd: template.initrd.as_deref(),
        limits: template.limits,
        network: Network::None,
        shape: template.shape,
        caches: None,
        dir: &dir,
        unit: &unit_name(root, vm),
        disk: Disk::Disposable,
        cancel,
    };
    plan.build_snapshot(&template.name, &template.basis, vm)
}

/// Ends the builds of this worker whose snapshot's name `of` picks, and waits until nothing of them is left.
pub(super) fn stop(root: &Path, of: impl Fn(&str) -> bool) {
    let mut all = builds();
    (all.waiting).retain(|Waiting { template: t, .. }| t.root != root || !of(&t.name));
    // The thread ends with the last one.
    ROOM.wake();
    end(
        all,
        |building| building.root == root && of(&building.name),
        false,
    );
}

/// Ends the build that runs, whose memory a job needs.
pub(super) fn give_way() {
    end(builds(), |_| true, true);
}

fn end(mut all: MutexGuard<'_, Builds>, which: impl Fn(&Building) -> bool, again: bool) {
    let Some(building) = all.building.as_mut().filter(|b| which(b)) else {
        return;
    };
    // One that was stopped for good is not made again because a job came too.
    if !building.cancel.swap(true, Ordering::AcqRel) || !again {
        building.again = again;
    }
    let (root, vm) = (building.root.clone(), building.vm);
    drop(all);
    // A build that waits for an answer of its VM gets none from now on.
    let _ = stop_named(&root, vm);
    drop(ENDED.wait_timeout_while(builds(), STOP_PATIENCE, |all| {
        all.building.as_ref().is_some_and(|b| b.vm == vm)
    }));
}

/// Waits until every snapshot that was asked for is made, has failed or waits for memory.
pub(super) fn settle(root: &Path) {
    drop(ENDED.wait_while(builds(), |all| {
        let waits = all.waiting.iter().any(|w| w.template.root == root);
        (waits && !all.idle) || all.building.as_ref().is_some_and(|b| b.root == root)
    }));
}

/// What to say of a start without a snapshot when there is no memory to make one now.
pub(super) fn short_of_memory(root: &Path, bytes: u64) -> Option<String> {
    let short = ROOM.short(bytes, &Bound::beside(root), room::available())?;
    Some(format!("no snapshot yet: {short}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::microvm;

    /// Keeps the build of a template with this name going until it is ended.
    const HELD: &str = "held";

    pub(super) fn hold(name: &str, cancel: &AtomicBool) {
        while name.starts_with(HELD) && !cancel.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn promise(bytes: u64) -> room::Promise {
        ROOM.promise(bytes, 0, Bound::here).unwrap()
    }

    fn building() -> Option<String> {
        builds().building.as_ref().map(|b| b.name.clone())
    }

    #[track_caller]
    fn eventually(what: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < deadline, "not within 10 s");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn setup() -> Setup {
        Setup {
            monitor: Monitor::Firecracker("/nowhere/firecracker".into()),
            kernel: "/nowhere/vmlinux".into(),
            agent: "/nowhere/agent".into(),
            guest_agent: None,
            snapshots: true,
            warm_up: None,
        }
    }

    #[test]
    fn a_start_without_a_snapshot_says_how_much_memory_jobs_leave() {
        let _all = promise(1 << 60);
        assert_eq!(
            short_of_memory("/nowhere".as_ref(), 4352 << 20).as_deref(),
            Some(
                "no snapshot yet: it takes 4352 MiB of memory, and the jobs of this worker leave 0"
            )
        );
    }

    #[test]
    fn a_snapshot_waits_until_jobs_leave_its_memory() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let root = &file.path().join("data");
        let jobs = promise(1 << 60);
        order(template(root, "held"));
        settle(root);
        assert_eq!(building(), None);
        assert_eq!(builds().waiting.len(), 1);
        drop(jobs);
        eventually(|| building().is_some());
        // Asked for again while it is made.
        order(template(root, "held"));
        stop(root, |_| true);
        assert!(snapshot::recently_failed("held").is_none());
        eventually(|| !builds().running);
    }

    #[test]
    fn a_job_that_needs_the_memory_of_a_snapshot_ends_its_build_which_begins_again_later() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let root = &file.path().join("data");
        order(template(root, "held"));
        eventually(|| building().is_some());
        // One that fits beside it leaves it alone.
        let small = promise(1);
        microvm::make_room(root);
        assert!(building().is_some());
        let large = promise(1 << 60);
        microvm::make_room(root);
        assert_eq!(building(), None);
        assert!(!ROOM.is_overdrawn(&Bound::here()));
        assert!(
            snapshot::recently_failed("held").is_none(),
            "it did not fail"
        );
        assert_eq!(builds().waiting.len(), 1);
        drop((small, large));
        eventually(|| building().is_some());
        stop(root, |_| true);
        eventually(|| !builds().running);
    }

    /// A template whose VM cannot start: the kernel is not there.
    fn template(root: &Path, name: &str) -> Template {
        let rootfs = images_dir(root).join("image.ext4");
        Template {
            root: root.to_owned(),
            setup: setup(),
            guest: GuestImage {
                lease: ImageLease::take(&rootfs),
                rootfs,
                env: Vec::new(),
                user: String::new(),
                record: GuestImageRecord {
                    digest: String::new(),
                    rootfs_bytes: 0,
                    built: false,
                    build_ns: None,
                },
            },
            engine: None,
            image_key: String::new(),
            initrd: Some("/nowhere/initrd".into()),
            limits: Limits {
                cpu_millis: 1000,
                memory_bytes: 128 << 20,
                pids: 64,
                disk_bytes: 1 << 30,
                lifetime_secs: 60,
            },
            shape: snapshot::Shape {
                system: System::Linux,
                vcpus: 1,
                mib: 128,
                scratch_bytes: 1 << 30,
                net: false,
                engine: false,
            },
            name: name.into(),
            basis: "0123456789abcdef".into(),
        }
    }

    #[test]
    fn a_build_that_fails_says_why_and_gives_its_image_back() {
        // Below a file, so that no build gets as far as a VM, and the room on the disk of this machine is not asked for.
        let file = tempfile::NamedTempFile::new().unwrap();
        let root = &file.path().join("data");
        let names: Vec<String> = (0..3)
            .map(|n| format!("{}-{:016x}", "ab".repeat(16), n))
            .collect();
        for name in names.iter().chain(&names) {
            order(template(root, name));
        }
        settle(root);
        for name in &names {
            assert!(snapshot::recently_failed(name).is_some());
        }
        let rootfs = images_dir(root).join("image.ext4");
        assert!(!leases().iter().any(|(path, _)| *path == rootfs));
        stop(root, |_| true);
    }
}
