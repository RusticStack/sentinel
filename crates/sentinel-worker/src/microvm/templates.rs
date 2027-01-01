//! The snapshots that VMs asked for, made one after the other beside the jobs. Nobody waits for one: a VM whose snapshot is
//! not there boots cold. One at a time, because each boots a guest that no job's reservation covers and writes what that
//! guest touched to the disk the jobs write to.

use std::{
    collections::VecDeque,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Condvar, PoisonError},
};

use super::*;

/// Shapes that wait. One that finds no place is asked for again by the next VM that boots cold.
const MAX_WAITING: usize = 16;
/// How long whoever ends a build waits for its VM to go.
const STOP_PATIENCE: Duration = Duration::from_secs(20);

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
}

struct Builds {
    waiting: VecDeque<Template>,
    building: Option<Building>,
    /// Whether the thread is there. It ends with the last build.
    running: bool,
}

static BUILDS: Mutex<Builds> = Mutex::new(Builds {
    waiting: VecDeque::new(),
    building: None,
    running: false,
});
static ENDED: Condvar = Condvar::new();

fn builds() -> MutexGuard<'static, Builds> {
    BUILDS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Has the snapshot made, unless it is on its way already.
pub(super) fn order(template: Template) {
    let mut all = builds();
    let same = |root: &Path, name: &str| root == template.root && name == template.name;
    let known = all.waiting.iter().any(|t| same(&t.root, &t.name))
        || (all.building.as_ref()).is_some_and(|b| same(&b.root, &b.name));
    if known || all.waiting.len() >= MAX_WAITING {
        return;
    }
    all.waiting.push_back(template);
    if !all.running {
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
        let mut all = builds();
        let Some(template) = all.waiting.pop_front() else {
            all.running = false;
            ENDED.notify_all();
            return;
        };
        let (name, vm, cancel) = (
            template.name.clone(),
            AttemptId::new(),
            Arc::new(AtomicBool::new(false)),
        );
        all.building = Some(Building {
            root: template.root.clone(),
            name: name.clone(),
            vm,
            cancel: Arc::clone(&cancel),
        });
        drop(all);
        // The template is gone, and with it the leases, before anybody is told that the build has ended.
        let built = catch_unwind(AssertUnwindSafe(|| build(template, vm, &cancel)))
            .unwrap_or_else(|_| Err(Error::Runtime("the build panicked".into())));
        if let Err(why) = built
            && !cancel.load(Ordering::Acquire)
        {
            snapshot::note_failure(&name, why.to_string());
        }
        builds().building = None;
        ENDED.notify_all();
    }
}

fn build(template: Template, vm: AttemptId, cancel: &AtomicBool) -> Result<()> {
    let root = &template.root;
    let disk = crate::spool::free_bytes(root);
    if snapshot::open(root, &template.name).is_some()
        || !has_room(
            &template.setup,
            template.shape.mib,
            available_memory(),
            disk,
        )
    {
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
        boot_limit: boot_limit(template.shape.system, Disk::Disposable),
        cancel,
    };
    plan.build_snapshot(&template.name, &template.basis, vm)
}

/// Ends the builds of this worker whose snapshot's name `of` picks, and waits until nothing of them is left.
pub(super) fn stop(root: &Path, of: impl Fn(&str) -> bool) {
    let mut all = builds();
    all.waiting.retain(|t| t.root != root || !of(&t.name));
    let Some(building) = (all.building.as_ref()).filter(|b| b.root == root && of(&b.name)) else {
        return;
    };
    let vm = building.vm;
    building.cancel.store(true, Ordering::Release);
    drop(all);
    // A build that waits for an answer of its VM gets none from now on.
    let _ = stop_named(root, vm);
    drop(ENDED.wait_timeout_while(builds(), STOP_PATIENCE, |all| {
        all.building.as_ref().is_some_and(|b| b.vm == vm)
    }));
}

/// Waits until every snapshot that was asked for is made or has failed.
pub(super) fn settle(root: &Path) {
    drop(ENDED.wait_while(builds(), |all| {
        all.waiting.iter().any(|t| t.root == root)
            || all.building.as_ref().is_some_and(|b| b.root == root)
    }));
}

/// Whether a guest with this much memory can be made beside the jobs. The disk was looked at when the snapshot was asked
/// for, but others were made since.
fn has_room(setup: &Setup, mib: u64, memory: Option<u64>, disk: Option<u64>) -> bool {
    short_of_memory(mib, memory).is_none()
        && snapshot::leaves_room(disk, setup.monitor.expected_bytes(mib))
}

/// What to say where a guest with this much memory cannot be made now. Jobs have been promised the memory of this machine,
/// so a snapshot takes only what lies idle.
pub(super) fn short_of_memory(mib: u64, free: Option<u64>) -> Option<String> {
    let free = free? >> 20;
    (free < mib).then(|| {
        format!("no snapshot yet: making one takes {mib} MiB of free memory, and this machine has {free}")
    })
}

pub(super) fn available_memory() -> Option<u64> {
    let info = fs::read_to_string("/proc/meminfo").ok()?;
    let line = info.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib << 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_that_lies_idle_is_read() {
        assert!(available_memory().unwrap() > 1 << 20);
    }

    #[test]
    fn a_snapshot_that_waited_is_made_only_where_memory_and_disk_still_have_room() {
        const GIB: u64 = 1 << 30;
        let mut setup = setup();
        let room = |setup: &Setup, memory, disk| has_room(setup, 4096, memory, disk);
        assert!(room(&setup, Some(4 * GIB), Some(20 * GIB)));
        assert!(room(&setup, None, None));
        assert!(!room(&setup, Some(4 * GIB - 1), Some(20 * GIB)));
        assert!(!room(&setup, Some(4 * GIB), Some(GIB)));
        // It writes the whole memory.
        setup.monitor = Monitor::CloudHypervisor("/nowhere/cloud-hypervisor".into());
        assert!(!room(&setup, Some(4 * GIB), Some(20 * GIB)));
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
    fn a_machine_without_the_memory_for_a_snapshot_says_how_much_it_wants() {
        assert_eq!(short_of_memory(4352, Some(4352 << 20)), None);
        assert_eq!(short_of_memory(4352, None), None);
        assert_eq!(
            short_of_memory(4352, Some(2100 << 20)).as_deref(),
            Some(
                "no snapshot yet: making one takes 4352 MiB of free memory, and this machine has 2100"
            )
        );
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
