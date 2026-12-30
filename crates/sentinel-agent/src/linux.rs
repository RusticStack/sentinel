use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    io::{self, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_protocol::{
    agent::{self, Exec, Reply, Request, Stream},
    archive, step_summary,
};

mod engine;
mod touched;

/// The job's root: the image under the overlay. Steps are chrooted here.
const JOB_ROOT: &str = "/job";
/// How long an exited step's pipes may stay open (a background child holding them) before `Exited` is sent.
const DRAIN: Duration = Duration::from_millis(500);
/// How long the drive with the caches has to appear. The worker puts it there before it asks.
const DRIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the Docker engine may take to answer after its start.
const ENGINE_START: Duration = Duration::from_secs(60);
/// The same between steps. Meanwhile nothing else is answered, so it stays below what the worker waits for an answer.
const ENGINE_RESTART: Duration = Duration::from_secs(20);

type Writer = Arc<Mutex<File>>;

/// A started command: the channel its end is reported on.
struct Running {
    done: mpsc::Sender<(Option<i32>, Option<i32>)>,
}

#[derive(Default)]
struct Children {
    by_pid: HashMap<i32, Running>,
    pid_of: HashMap<u32, i32>,
}

pub fn main() {
    if let Err(e) = boot() {
        console(&format!("sentinel-agent: boot failed: {e}"));
        power_off();
    }
    let children = Arc::new(Mutex::new(Children::default()));
    // The worker asks whether the engine answers; here it only gets a head start.
    let starting = Arc::clone(&children);
    if engine::wanted() {
        thread::spawn(move || {
            if let Err(e) = engine::ensure(&starting, ENGINE_START) {
                console(&format!("sentinel-agent: {e}"));
            }
        });
    }
    let reaper = Arc::clone(&children);
    thread::spawn(move || reap(&reaper));
    match listen() {
        Ok(listener) => loop {
            match accept(&listener) {
                Ok(conn) => {
                    let children = Arc::clone(&children);
                    thread::spawn(move || {
                        if let Err(e) = serve(conn, &children) {
                            console(&format!("sentinel-agent: connection ended: {e}"));
                        }
                    });
                }
                Err(e) => {
                    console(&format!("sentinel-agent: accept failed: {e}"));
                    thread::sleep(Duration::from_millis(100));
                }
            }
        },
        Err(e) => {
            console(&format!("sentinel-agent: cannot listen on vsock: {e}"));
            power_off();
        }
    }
}

fn console(line: &str) {
    if let Ok(mut c) = File::options().write(true).open("/dev/console") {
        let _ = writeln!(c, "{line}");
    }
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::other("NUL in path"))
}

fn mount(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: &str,
) -> io::Result<()> {
    std::fs::create_dir_all(target)?;
    let (source, target, fstype, data) = (cstr(source)?, cstr(target)?, cstr(fstype)?, cstr(data)?);
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        Err(io::Error::new(e.kind(), format!("mount {target:?}: {e}")))
    }
}

/// The cgroup every step is started in, as the file that takes a pid; absent when the guest kernel has no cgroup
/// v2 with a memory controller.
static JOB_PROCS: OnceLock<File> = OnceLock::new();
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Creates the cgroup the steps run in (`memory.max` stays unlimited until [`Request::MemoryLimit`] sets it). The
/// agent and the kernel threads stay in the root cgroup, so a step that exhausts its memory is killed there and
/// the agent keeps the memory it needs to report it.
fn job_cgroup() {
    let setup = || -> io::Result<File> {
        mount(
            "cgroup2",
            CGROUP_ROOT,
            "cgroup2",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            "",
        )?;
        std::fs::write(format!("{CGROUP_ROOT}/cgroup.subtree_control"), "+memory")?;
        // Beside the cgroup of a Docker engine, when the job has one.
        let steps = if engine::wanted() { "job/steps" } else { "job" };
        std::fs::create_dir_all(format!("{CGROUP_ROOT}/{steps}"))?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(format!("{CGROUP_ROOT}/{steps}/cgroup.procs"))
    };
    match setup() {
        Ok(procs) => {
            let _ = JOB_PROCS.set(procs);
        }
        Err(e) => console(&format!("sentinel-agent: no job cgroup: {e}")),
    }
}

fn set_memory_limit(bytes: u64) -> io::Result<()> {
    if JOB_PROCS.get().is_none() {
        return Err(io::Error::other("the guest kernel has no memory cgroup"));
    }
    std::fs::write(format!("{CGROUP_ROOT}/job/memory.max"), bytes.to_string())?;
    // No swap exists, but a swap device added later must not let a step outgrow its limit.
    let _ = std::fs::write(format!("{CGROUP_ROOT}/job/memory.swap.max"), "0");
    Ok(())
}

/// The least a job's `/tmp` holds, whatever the scratch disk offers: a smaller one breaks ordinary tools (package
/// managers, compilers, `mktemp`-heavy test suites). The worker never builds a scratch disk under 1 GiB, so
/// only a guest whose disk reads smaller than it was declared meets the floor.
const MIN_TMP_BYTES: u64 = 64 << 20;

/// The size of the guest's `/tmp` tmpfs: the capacity of its scratch disk (the job's declared `resources.disk`,
/// at least 1 GiB, less what ext4 keeps for itself), so `/tmp` is bounded by the same budget as the workspace
/// instead of by a fixed figure; raised to [`MIN_TMP_BYTES`] when the disk is smaller than that; and never
/// more than the guest's memory, which is what the tmpfs stores its bytes in: a size past it is a promise the
/// guest cannot keep, and a job that believes it is OOM-killed instead of getting `ENOSPC`. The memory limit
/// of the job's cgroup still applies to those bytes.
fn tmp_size(scratch_bytes: u64, memory_bytes: u64) -> u64 {
    scratch_bytes.max(MIN_TMP_BYTES).min(memory_bytes)
}

/// The size of the file system mounted at `path`, as a step could fill it.
fn scratch_capacity(path: &str) -> io::Result<u64> {
    let path = cstr(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `path` is NUL-terminated and `stat` is a writable `statvfs`.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `statvfs` returned 0, so it filled the structure.
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_blocks.saturating_mul(stat.f_frsize))
}

/// The memory the guest has.
fn memory_capacity() -> io::Result<u64> {
    let mut info = std::mem::MaybeUninit::<libc::sysinfo>::zeroed();
    // SAFETY: `info` is a writable `sysinfo`.
    if unsafe { libc::sysinfo(info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sysinfo` returned 0, so it filled the structure.
    let info = unsafe { info.assume_init() };
    match info.totalram.saturating_mul(u64::from(info.mem_unit)) {
        // A tmpfs of size 0 has no limit at all.
        0 => Err(io::Error::other("the guest reports no memory")),
        bytes => Ok(bytes),
    }
}

fn boot() -> io::Result<()> {
    mount("proc", "/proc", "proc", 0, "")?;
    mount("sysfs", "/sys", "sysfs", 0, "")?;
    job_cgroup();
    mount("devtmpfs", "/dev", "devtmpfs", 0, "")?;
    mount("/dev/vda", "/lower", "ext4", libc::MS_RDONLY, "")?;
    mount("/dev/vdb", "/scratch", "ext4", libc::MS_NOATIME, "")?;
    std::fs::create_dir_all("/scratch/upper")?;
    std::fs::create_dir_all("/scratch/work")?;
    // Two file systems lie below it. Without `xino` a file would name another device than its directory, which programs take
    // for the edge of a mount.
    mount(
        "overlay",
        JOB_ROOT,
        "overlay",
        0,
        "lowerdir=/lower,upperdir=/scratch/upper,workdir=/scratch/work,xino=on",
    )?;
    let nodev = libc::MS_NOSUID | libc::MS_NODEV;
    mount("proc", "/job/proc", "proc", nodev | libc::MS_NOEXEC, "")?;
    mount(
        "sysfs",
        "/job/sys",
        "sysfs",
        nodev | libc::MS_NOEXEC | libc::MS_RDONLY,
        "",
    )?;
    mount("/dev", "/job/dev", "", libc::MS_BIND | libc::MS_REC, "")?;
    mount(
        "tmpfs",
        "/job/dev/shm",
        "tmpfs",
        nodev,
        "mode=1777,size=64m",
    )?;
    devices("/job/dev", tty_group(JOB_ROOT))?;
    // Runtimes size themselves by the limits they find here. The engine mounts its own at this place, and the kernel
    // refuses the same file system twice on one.
    if JOB_PROCS.get().is_some() && !engine::wanted() {
        mount(
            "cgroup2",
            &format!("{JOB_ROOT}{CGROUP_ROOT}"),
            "cgroup2",
            nodev | libc::MS_NOEXEC | libc::MS_RDONLY,
            "",
        )?;
    }
    let tmp = tmp_size(scratch_capacity("/scratch")?, memory_capacity()?);
    mount(
        "tmpfs",
        "/job/tmp",
        "tmpfs",
        nodev,
        &format!("mode=1777,size={tmp}"),
    )?;
    // What a step is given as secrets lives in memory only, whatever the image does with /run.
    for dir in agent::SECRET_MOUNTS {
        mount(
            "tmpfs",
            &format!("{JOB_ROOT}{dir}"),
            "tmpfs",
            nodev,
            "mode=0755,size=64m",
        )?;
    }
    // Every step writes a file of its own here, as whatever user its image names.
    let summaries = format!("{JOB_ROOT}{}", step_summary::MOUNT);
    std::fs::create_dir_all(&summaries)?;
    std::fs::set_permissions(&summaries, std::fs::Permissions::from_mode(0o1777))?;
    std::fs::create_dir_all("/job/workspace")?;
    // SAFETY: the pointer and the length are those of one live string.
    if unsafe { libc::sethostname(agent::HOST_NAME.as_ptr().cast(), agent::HOST_NAME.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    std::fs::create_dir_all("/job/etc")?;
    std::fs::write("/job/etc/hosts", agent::HOSTS)?;
    loopback_up()?;
    if let Some(net) = parse_net(&std::fs::read_to_string("/proc/cmdline").unwrap_or_default()) {
        configure_net(&net)?;
    }
    if let Some(dns) = cmdline_value("sentinel.dns") {
        std::fs::write("/job/etc/resolv.conf", format!("nameserver {dns}\n"))?;
    }
    if engine::wanted() {
        engine::prepare()?;
    }
    Ok(())
}

/// Waits for the drive with the caches to take the place of the empty one and mounts each at its path, see
/// [`Request::Caches`].
fn show_caches(sectors: u64, paths: &[String], workspace: bool) -> io::Result<()> {
    let drive = if engine::wanted() { "vdd" } else { "vdc" };
    let size = format!("/sys/block/{drive}/size");
    let until = std::time::Instant::now() + DRIVE_TIMEOUT;
    while std::fs::read_to_string(&size)?.trim().parse() != Ok(sectors) {
        if std::time::Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(1));
    }
    let read_only = libc::MS_RDONLY | libc::MS_NOATIME;
    mount(&format!("/dev/{drive}"), "/caches", "ext4", read_only, "")?;
    for (index, path) in paths.iter().enumerate() {
        if !path.starts_with(&format!("{JOB_ROOT}/")) {
            return Err(io::Error::other(format!("{path} is outside the job root")));
        }
        lay_over(&index.to_string(), path, "")?;
    }
    if workspace {
        // One mount, so that a job can remove or replace a cached directory in it like any other. Giving the files to the
        // user of a step copies none of them.
        lay_over(
            "workspace",
            &format!("{JOB_ROOT}/workspace"),
            ",metacopy=on",
        )?;
    }
    Ok(())
}

/// Mounts the directory `name` of the drive at `path`, below a layer of its own on the guest's disk.
fn lay_over(name: &str, path: &str, options: &str) -> io::Result<()> {
    let (lower, own) = (format!("/caches/{name}"), format!("/scratch/caches/{name}"));
    let (upper, work) = (format!("{own}/upper"), format!("{own}/work"));
    std::fs::create_dir_all(&upper)?;
    std::fs::create_dir(&work)?;
    // The merged root is this directory, and has to look as the cache's own does.
    let meta = std::fs::metadata(&lower)?;
    std::fs::set_permissions(&upper, meta.permissions())?;
    std::fs::set_times(
        &upper,
        std::fs::FileTimes::new().set_modified(meta.modified()?),
    )?;
    let layers = format!("lowerdir={lower},upperdir={upper},workdir={work},xino=on{options}");
    mount("overlay", path, "overlay", 0, &layers)
}

/// Adds what a container's `/dev` has and the kernel's own lacks: terminals, message queues and the names of the standard
/// streams.
fn devices(dev: &str, tty: Option<u32>) -> io::Result<()> {
    let group = tty.map_or_default(|gid| format!(",gid={gid}"));
    mount(
        "devpts",
        &format!("{dev}/pts"),
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        &format!("newinstance,ptmxmode=0666,mode=0620{group}"),
    )?;
    for (name, target) in [
        ("ptmx", "pts/ptmx"),
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let path = format!("{dev}/{name}");
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => std::os::unix::fs::symlink(target, &path)?,
        }
    }
    // A kernel can be built without them.
    if let Err(e) = mount(
        "mqueue",
        &format!("{dev}/mqueue"),
        "mqueue",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "",
    ) {
        console(&format!("sentinel-agent: no message queues: {e}"));
    }
    Ok(())
}

/// The group that terminals belong to in this image, when it has one.
fn tty_group(root: &str) -> Option<u32> {
    let groups = std::fs::read_to_string(format!("{root}/etc/group")).ok()?;
    let tty = groups.lines().find_map(|line| line.strip_prefix("tty:"))?;
    tty.split(':').nth(1)?.parse().ok()
}

fn cmdline_value(key: &str) -> Option<String> {
    let line = std::fs::read_to_string("/proc/cmdline").ok()?;
    line.split_whitespace()
        .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
        .map(str::to_owned)
}

/// The guest's one network interface, as the worker states it on the kernel command line
/// (`sentinel.ip=<address>/<prefix> sentinel.gw=<gateway>`); absent for a job without network, whose VM has no
/// interface at all.
#[derive(Debug, PartialEq, Eq)]
struct NetConfig {
    addr: [u8; 4],
    prefix: u8,
    gateway: [u8; 4],
}

fn parse_net(cmdline: &str) -> Option<NetConfig> {
    let value = |key: &str| {
        cmdline
            .split_whitespace()
            .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
    };
    let (addr, prefix) = value("sentinel.ip")?.split_once('/')?;
    let prefix: u8 = prefix.parse().ok().filter(|p| (1..=30).contains(p))?;
    let addr: std::net::Ipv4Addr = addr.parse().ok()?;
    let gateway: std::net::Ipv4Addr = value("sentinel.gw")?.parse().ok()?;
    Some(NetConfig {
        addr: addr.octets(),
        prefix,
        gateway: gateway.octets(),
    })
}

fn netmask(prefix: u8) -> [u8; 4] {
    (u32::MAX << (32 - u32::from(prefix))).to_be_bytes()
}

fn sockaddr_in(ip: [u8; 4]) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        // The octets in memory order are the address in network byte order.
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip),
        },
        sin_zero: [0; 8],
    }
}

/// The kernel's `struct rtentry` (`SIOCADDRT`), declared here because not every libc target has it.
#[repr(C)]
struct RtEntry {
    pad1: libc::c_ulong,
    dst: libc::sockaddr_in,
    gateway: libc::sockaddr_in,
    genmask: libc::sockaddr_in,
    flags: libc::c_ushort,
    pad2: libc::c_short,
    pad3: libc::c_ulong,
    pad4: *mut libc::c_void,
    metric: libc::c_short,
    dev: *mut libc::c_char,
    mtu: libc::c_ulong,
    window: libc::c_ulong,
    irtt: libc::c_ushort,
}

const RTF_UP: u16 = 0x1;
const RTF_GATEWAY: u16 = 0x2;
const SIOCADDRT: libc::c_ulong = 0x890B;
const SIOCSIFADDR: libc::c_ulong = 0x8916;
const SIOCSIFNETMASK: libc::c_ulong = 0x891C;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
/// `RNDADDENTROPY`: `_IOW('R', 0x03, int[2])`.
const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
/// `RNDRESEEDCRNG`: `_IO('R', 0x07)`.
const RNDRESEEDCRNG: libc::c_ulong = 0x5207;

fn ifreq(name: &str) -> libc::ifreq {
    // SAFETY: ifreq is plain data; zeroed is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, b) in name.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
        req.ifr_name[i] = b as libc::c_char;
    }
    req
}

fn inet_socket() -> io::Result<OwnedFd> {
    // SAFETY: a plain socket call; the descriptor is owned below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor this function owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Gives `eth0` its address, brings it up and routes everything through the gateway. The interface is the
/// one virtio-net device the VMM was given; its driver is built in, so it exists when `/init` starts.
fn configure_net(net: &NetConfig) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let sock = inet_socket()?;
    let fd = sock.as_raw_fd();
    let set_addr = |request: libc::c_ulong, ip: [u8; 4]| -> io::Result<()> {
        let mut req = ifreq("eth0");
        // SAFETY: sockaddr and sockaddr_in are both 16 bytes; ifru_addr is the union member these requests read.
        unsafe {
            std::ptr::write(
                std::ptr::addr_of_mut!(req.ifr_ifru.ifru_addr).cast::<libc::sockaddr_in>(),
                sockaddr_in(ip),
            );
        }
        // SAFETY: req is a valid ifreq for the request and lives across the call.
        if unsafe { libc::ioctl(fd, request as _, &req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    set_addr(SIOCSIFADDR, net.addr)?;
    set_addr(SIOCSIFNETMASK, netmask(net.prefix))?;
    let mut req = ifreq("eth0");
    req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    // SAFETY: req is a valid ifreq for SIOCSIFFLAGS and lives across the call.
    if unsafe { libc::ioctl(fd, SIOCSIFFLAGS as _, &req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let route = RtEntry {
        pad1: 0,
        dst: sockaddr_in([0; 4]),
        gateway: sockaddr_in(net.gateway),
        genmask: sockaddr_in([0; 4]),
        flags: (RTF_UP | RTF_GATEWAY) as libc::c_ushort,
        pad2: 0,
        pad3: 0,
        pad4: std::ptr::null_mut(),
        metric: 0,
        dev: std::ptr::null_mut(),
        mtu: 0,
        window: 0,
        irtt: 0,
    };
    // SAFETY: route is a valid rtentry for SIOCADDRT and lives across the call.
    if unsafe { libc::ioctl(fd, SIOCADDRT as _, &route) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a restored guest needs before it runs a step (`Request::Resume`): fresh randomness credited to the
/// kernel's pool and the current wall clock.
fn resume(entropy: &[u8], realtime_ns: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    if !entropy.is_empty() {
        let n = entropy.len().min(512);
        let mut info = Vec::with_capacity(8 + n);
        info.extend_from_slice(&((n * 8) as i32).to_ne_bytes());
        info.extend_from_slice(&(n as i32).to_ne_bytes());
        info.extend_from_slice(&entropy[..n]);
        let pool = File::options().write(true).open("/dev/urandom")?;
        // SAFETY: info is a rand_pool_info header followed by n bytes, as RNDADDENTROPY reads.
        if unsafe { libc::ioctl(pool.as_raw_fd(), RNDADDENTROPY as _, info.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // A pool that was ready before takes the bytes in but keeps its key for up to a minute, the same key in every
        // guest restored from this snapshot. The VMM's own notice of the restore may be handled only after a step began.
        // SAFETY: the request takes no argument.
        if unsafe { libc::ioctl(pool.as_raw_fd(), RNDRESEEDCRNG as _) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let at = libc::timespec {
        tv_sec: (realtime_ns / 1_000_000_000) as _,
        tv_nsec: (realtime_ns % 1_000_000_000) as libc::c_long,
    };
    // SAFETY: at is a valid timespec for the call.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &at) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Brings `lo` up, as a container's network namespace has it.
fn loopback_up() -> io::Result<()> {
    // SAFETY: a plain socket call; the descriptor is owned below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor this function owns.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: ifreq is plain data; zeroed is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, b) in b"lo".iter().enumerate() {
        req.ifr_name[i] = *b as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    use std::os::fd::AsRawFd;
    // SAFETY: req is a valid ifreq for SIOCSIFFLAGS and lives across the call.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn power_off() -> ! {
    // SAFETY: sync takes no arguments; reboot makes Firecracker end the VM.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_AUTOBOOT);
    }
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

fn listen() -> io::Result<OwnedFd> {
    // SAFETY: a plain socket call; the descriptor is owned below.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor this function owns.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: sockaddr_vm is plain data; zeroed is a valid value.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = agent::PORT;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    use std::os::fd::AsRawFd;
    // SAFETY: addr is a valid sockaddr_vm of the given size.
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: listening on an owned, bound socket.
    if unsafe { libc::listen(sock.as_raw_fd(), 8) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

fn accept(listener: &OwnedFd) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    // SAFETY: accept on an owned listening socket; null address pointers are allowed.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor the File now owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn send(writer: &Writer, reply: &Reply) -> io::Result<()> {
    let mut w = writer
        .lock()
        .map_err(|_| io::Error::other("writer poisoned"))?;
    agent::write(&mut *w, reply)
}

fn serve(conn: File, children: &Arc<Mutex<Children>>) -> io::Result<()> {
    let writer: Writer = Arc::new(Mutex::new(conn.try_clone()?));
    let mut reader = BufReader::with_capacity(agent::CHUNK, conn);
    match agent::read::<Request>(&mut reader)? {
        Some(Request::Hello { .. }) => {}
        other => return Err(io::Error::other(format!("expected Hello, got {other:?}"))),
    }
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    send(
        &writer,
        &Reply::Ready {
            version: agent::VERSION,
            kernel: kernel.trim().to_owned(),
        },
    )?;
    let mut noted = HashMap::new();
    while let Some(request) = agent::read::<Request>(&mut reader)? {
        match request {
            Request::Note { root } => {
                let reply = match touched::Noted::take(Path::new(&root)) {
                    Ok(now) => {
                        noted.insert(root, now);
                        Reply::Done
                    }
                    Err(e) => Reply::Failed {
                        message: format!("note {root}: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::Touched { root } => {
                tell(&writer, &noted, &root, |before, out| {
                    before.write_touched(Path::new(&root), out)
                })?;
            }
            Request::Changes { root } => {
                tell(&writer, &noted, &root, |before, out| {
                    before.pack_changes(Path::new(&root), out).map(drop)
                })?;
            }
            Request::Caches {
                sectors,
                paths,
                workspace,
            } => {
                let reply = match show_caches(sectors, &paths, workspace) {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: format!("caches: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::Put { root } => {
                let reply = match put(&mut reader, &root) {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: format!("put {root}: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::Get { root, paths, links } => {
                if let Err(e) = get(&writer, &root, &paths, links) {
                    send(
                        &writer,
                        &Reply::Failed {
                            message: format!("get {root}: {e}"),
                        },
                    )?;
                }
            }
            Request::Engine => {
                let reply = match engine::ensure(children, ENGINE_START) {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: e.to_string(),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::Exec(exec) => {
                // It went with everything else when an earlier step ran out of time or left no process behind.
                if let Err(e) = engine::ensure(children, ENGINE_RESTART) {
                    // It answered before the first step, so the job broke it. What needs it fails by itself.
                    send(
                        &writer,
                        &Reply::Output {
                            id: exec.id,
                            stream: Stream::Stderr,
                            bytes: format!("sentinel: {e}\n").into_bytes(),
                        },
                    )?;
                }
                let id = exec.id;
                if let Err(e) = start(exec, &writer, children, &mut noted) {
                    let (code, why) = crate::not_started(&e);
                    send(
                        &writer,
                        &Reply::Output {
                            id,
                            stream: Stream::Stderr,
                            bytes: why.into_bytes(),
                        },
                    )?;
                    send(
                        &writer,
                        &Reply::Exited {
                            id,
                            code: Some(code),
                            signal: None,
                        },
                    )?;
                }
            }
            Request::Signal { id, signal } => {
                let pid = children
                    .lock()
                    .ok()
                    .and_then(|c| c.pid_of.get(&id).copied());
                if let Some(pid) = pid {
                    // SAFETY: signalling the step's process group; it may already be gone.
                    unsafe { libc::kill(-pid, signal) };
                }
            }
            Request::SignalAll { signal } => {
                // From PID 1, kill(-1) reaches every process except the caller.
                // SAFETY: plain syscall.
                unsafe { libc::kill(-1, signal) };
                if signal == libc::SIGKILL {
                    engine::killed();
                }
                send(&writer, &Reply::Done)?;
            }
            Request::KillStrays => {
                let cleared = kill_strays();
                engine::killed();
                let reply = match cleared {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: format!("processes left by earlier steps: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::OomKills => send(&writer, &Reply::OomKills(oom_kills()))?,
            Request::Resume {
                entropy,
                realtime_ns,
            } => {
                let reply = match resume(&entropy, realtime_ns) {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: format!("resume: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::MemoryLimit { bytes } => {
                let reply = match set_memory_limit(bytes) {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: format!("memory limit: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::WaitIdle { timeout_ms } => {
                let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
                let idle = loop {
                    if !children.lock().is_ok_and(|c| !c.by_pid.is_empty()) {
                        break true;
                    }
                    if Instant::now() >= deadline {
                        break false;
                    }
                    thread::sleep(Duration::from_millis(5));
                };
                send(&writer, &Reply::Idle(idle))?;
            }
            Request::Wipe { dirs } => {
                let reply = match wipe(&dirs) {
                    Ok(()) => Reply::Done,
                    Err(e) => Reply::Failed {
                        message: format!("wipe: {e}"),
                    },
                };
                send(&writer, &reply)?;
            }
            Request::Shutdown => power_off(),
            Request::Hello { .. } | Request::Data(_) | Request::End => {
                return Err(io::Error::other("unexpected frame"));
            }
        }
    }
    Ok(())
}

/// How long killed processes may take to be gone.
const CLEAR_TIMEOUT: Duration = Duration::from_secs(10);

/// Kills every process but this one, and returns once they are gone: until then one of them could still read what the
/// next step is given. Whatever loses its parent becomes a child of PID 1, so without a child there is no process left.
fn kill_strays() -> io::Result<()> {
    let deadline = Instant::now() + CLEAR_TIMEOUT;
    loop {
        // SAFETY: plain syscall. From PID 1 it reaches every process except the caller.
        unsafe { libc::kill(-1, libc::SIGKILL) };
        // SAFETY: `info` is a writable `siginfo_t`, for which all zeroes is a value. `WNOWAIT` leaves a dead child to
        // the reaper.
        let rc = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_ALL,
                0,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ECHILD) => return Ok(()),
                Some(libc::EINTR) => {}
                _ => return Err(error),
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("they would not end"));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// Empties each directory (see [`Request::Wipe`]): the job root's own, never the guest's.
fn wipe(dirs: &[String]) -> io::Result<()> {
    for dir in dirs {
        if !dir.starts_with("/job/") || dir.split('/').any(|c| c == "..") {
            return Err(io::Error::other(format!("{dir}: outside the job root")));
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(())
}

fn oom_kills() -> u64 {
    std::fs::read_to_string("/proc/vmstat")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("oom_kill ")?.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// Reads `Data` frames as one byte stream until `End`.
struct DataIn<'a, R: Read> {
    reader: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    ended: bool,
}

impl<R: Read> Read for DataIn<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.buf.len() {
            if self.ended {
                return Ok(0);
            }
            match agent::read::<Request>(self.reader)? {
                Some(Request::Data(bytes)) => {
                    self.buf = bytes;
                    self.pos = 0;
                }
                Some(Request::End) => self.ended = true,
                other => return Err(io::Error::other(format!("expected Data, got {other:?}"))),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: Read> DataIn<'_, R> {
    /// Consumes what the archive left unread, through `End`, so the stream stays in step.
    fn finish(&mut self) -> io::Result<()> {
        let mut sink = [0u8; 8192];
        while self.read(&mut sink)? > 0 {}
        Ok(())
    }
}

fn put(reader: &mut impl Read, root: &str) -> io::Result<()> {
    let mut data = DataIn {
        reader,
        buf: Vec::new(),
        pos: 0,
        ended: false,
    };
    let result = (|| {
        if !root.starts_with('/') {
            return Err(io::Error::other("root must be absolute"));
        }
        archive::unpack(&mut data, Path::new(root))
    })();
    // Read through `End` even after a failure, so the next request starts on a frame boundary.
    data.finish()?;
    result
}

/// Writes a byte stream as `Data` frames of at most [`agent::CHUNK`].
struct DataOut<'a> {
    writer: &'a Writer,
    buf: Vec<u8>,
}

impl Write for DataOut<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let room = agent::CHUNK - self.buf.len();
        let n = bytes.len().min(room);
        self.buf.extend_from_slice(&bytes[..n]);
        if self.buf.len() == agent::CHUNK {
            self.flush()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            send(self.writer, &Reply::Data(std::mem::take(&mut self.buf)))?;
        }
        Ok(())
    }
}

/// Answers with the stream `write` makes from what was noted of `root`.
fn tell(
    writer: &Writer,
    noted: &HashMap<String, touched::Noted>,
    root: &str,
    write: impl FnOnce(&touched::Noted, &mut DataOut<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut out = DataOut {
        writer,
        buf: Vec::with_capacity(agent::CHUNK),
    };
    let told = match noted.get(root) {
        Some(before) => write(before, &mut out).and_then(|()| out.flush()),
        None => Err(io::Error::other("nothing was noted")),
    };
    let reply = match told {
        Ok(()) => Reply::End,
        Err(e) => Reply::Failed {
            message: format!("changes of {root}: {e}"),
        },
    };
    send(writer, &reply)
}

fn get(writer: &Writer, root: &str, paths: &[String], links: bool) -> io::Result<()> {
    let root = Path::new(root);
    let mut out = DataOut {
        writer,
        buf: Vec::with_capacity(agent::CHUNK),
    };
    {
        let mut packer = archive::Packer::new(&mut out);
        if links {
            packer = packer.keep_links();
        }
        for rel in paths {
            let rel = rel.trim_start_matches('/');
            if rel.split('/').any(|c| c == "..") {
                return Err(io::Error::other(format!("{rel}: escapes the root")));
            }
            let rel = standing_at(root, Path::new(rel));
            let full = root.join(&rel);
            if std::fs::symlink_metadata(&full).is_ok() {
                packer.append_all(&rel, &full)?;
            }
        }
        packer.finish()?;
    }
    out.flush()?;
    send(writer, &Reply::End)
}

/// `rel`, or the part of it that ends at the first link or file on the way: the job may have put one there, and the
/// worker has to see that instead of what lies behind it.
fn standing_at(root: &Path, rel: &Path) -> PathBuf {
    let mut at = PathBuf::new();
    for part in rel.components() {
        at.push(part);
        if std::fs::symlink_metadata(root.join(&at)).is_ok_and(|meta| !meta.is_dir()) {
            break;
        }
    }
    at
}

/// Resolves `argv[0]` inside the job root, as the shell there would through `PATH`.
fn resolve(program: &str, env: &[(String, String)]) -> io::Result<PathBuf> {
    if program.contains('/') {
        return Ok(PathBuf::from(program));
    }
    let path = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    for dir in path.split(':').filter(|d| d.starts_with('/')) {
        let candidate = Path::new(dir).join(program);
        let inside = Path::new(JOB_ROOT).join(candidate.strip_prefix("/").unwrap_or(&candidate));
        if std::fs::metadata(&inside)
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("{program}: not found in PATH"),
    ))
}

/// Who a step runs as: the image's `USER`, resolved against the image's own passwd and group files.
struct Identity {
    uid: libc::uid_t,
    gid: libc::gid_t,
    groups: Vec<libc::gid_t>,
}

/// Resolves an image `USER` (`name`, `uid`, `name:group` or `uid:gid`) to ids. Empty and root stay root and
/// return `None`; a name the image does not define is an error, as it is for `podman run`.
fn resolve_identity(root: &str, spec: &str) -> io::Result<Option<Identity>> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(None);
    }
    let read =
        |name: &str| std::fs::read_to_string(format!("{root}/etc/{name}")).unwrap_or_default();
    let (passwd, group) = (read("passwd"), read("group"));
    let (user, wanted_group) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    let fail = |what: &str| io::Error::other(format!("image user {spec:?}: {what} not found"));
    // passwd: name:x:uid:gid:...
    let entry = passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 || (f[0] != user && f[2] != user) {
            return None;
        }
        Some((
            f[0].to_owned(),
            f[2].parse::<u32>().ok()?,
            f[3].parse::<u32>().ok()?,
        ))
    });
    let (name, uid, primary) = match (entry, user.parse::<u32>()) {
        (Some(e), _) => e,
        (None, Ok(uid)) => (String::new(), uid, 0),
        (None, Err(_)) => return Err(fail("user")),
    };
    let gid = match wanted_group {
        None => primary,
        Some(g) => match g.parse::<u32>() {
            Ok(gid) => gid,
            Err(_) => group
                .lines()
                .find_map(|line| {
                    let f: Vec<&str> = line.split(':').collect();
                    (f.len() >= 3 && f[0] == g)
                        .then(|| f[2].parse::<u32>().ok())
                        .flatten()
                })
                .ok_or_else(|| fail("group"))?,
        },
    };
    let mut groups = vec![gid];
    if !name.is_empty() {
        for line in group.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 4
                && f[3].split(',').any(|m| m == name)
                && let Ok(g) = f[2].parse::<u32>()
                && !groups.contains(&g)
            {
                groups.push(g);
            }
        }
    }
    if uid == 0 && gid == 0 && groups == [0] {
        return Ok(None);
    }
    Ok(Some(Identity { uid, gid, groups }))
}

/// Gives `path` and everything below it (symlinks themselves, never their targets) to the step's user.
fn chown_tree(path: &Path, identity: &Identity, noted: &mut [(&Path, &mut touched::Noted)]) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if (meta.uid(), meta.gid()) != (identity.uid, identity.gid) {
        touched::unnoticed(noted, path, || {
            let _ = std::os::unix::fs::lchown(path, Some(identity.uid), Some(identity.gid));
        });
    }
    if meta.is_dir()
        && let Ok(entries) = std::fs::read_dir(path)
    {
        for entry in entries.flatten() {
            chown_tree(&entry.path(), identity, noted);
        }
    }
}

fn start(
    exec: Exec,
    writer: &Writer,
    children: &Arc<Mutex<Children>>,
    noted: &mut HashMap<String, touched::Noted>,
) -> io::Result<()> {
    let program = exec
        .argv
        .first()
        .ok_or_else(|| io::Error::other("empty argv"))?;
    let resolved = resolve(program, &exec.env)?;
    let root = cstr(&exec.root)?;
    let workdir = cstr(&exec.workdir)?;
    let identity = resolve_identity(&exec.root, &exec.user)?;
    if let Some(identity) = &identity {
        // The workspace was unpacked by root; the step's user has to be able to write it.
        let workdir = PathBuf::from(format!("{}{}", exec.root, exec.workdir));
        let mut noted: Vec<_> = noted
            .iter_mut()
            .map(|(root, noted)| (Path::new(root), noted))
            .filter(|(root, _)| workdir.starts_with(root) || root.starts_with(&workdir))
            .collect();
        chown_tree(&workdir, identity, &mut noted);
    }
    let mut command = Command::new(&resolved);
    command
        .args(&exec.argv[1..])
        .env_clear()
        .envs(exec.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // No core dump, whatever a step does: its memory may hold secrets (a container runs with the same
    // `core=0:0` limit and with `no-new-privileges`).
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let groups: Vec<libc::gid_t> = identity
        .as_ref()
        .map(|i| i.groups.clone())
        .unwrap_or_default();
    let ids = identity.as_ref().map(|i| (i.uid, i.gid));
    let procs = JOB_PROCS.get().map(AsRawFd::as_raw_fd);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(move || {
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = procs {
                // Into the steps' memory cgroup, before the program (or anything it forks) allocates.
                if libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::chroot(root.as_ptr()) != 0 || libc::chdir(workdir.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some((uid, gid)) = ids {
                // Groups first, the user last: after setuid the process may no longer change either.
                if libc::setgroups(groups.len(), groups.as_ptr()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    // Hold the table across spawn: the reaper takes no child before it is registered, or before a failed start has
    // reaped its own.
    let mut table = children
        .lock()
        .map_err(|_| io::Error::other("children poisoned"))?;
    let mut child = command
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("{program} in {}: {e}", exec.workdir)))?;
    let pid = child.id() as i32;
    let (done_tx, done_rx) = mpsc::channel();
    table.by_pid.insert(pid, Running { done: done_tx });
    table.pid_of.insert(exec.id, pid);
    drop(table);
    let (eof_tx, eof_rx) = mpsc::channel::<()>();
    let pipes = [
        (child.stdout.take().map(OwnedFd::from), Stream::Stdout),
        (child.stderr.take().map(OwnedFd::from), Stream::Stderr),
    ];
    // The Child is never waited on here: the reaper owns waitpid.
    drop(child);
    let mut pumps = Vec::with_capacity(pipes.len());
    for (pipe, stream) in pipes {
        let Some(pipe) = pipe else { continue };
        pumps.push(Pump::start(
            File::from(pipe),
            Arc::clone(writer),
            exec.id,
            stream,
            eof_tx.clone(),
        ));
    }
    drop(eof_tx);
    let (writer, children, id) = (Arc::clone(writer), Arc::clone(children), exec.id);
    thread::spawn(move || {
        let (code, signal) = done_rx.recv().unwrap_or((None, None));
        // Both pipes, unless a background child keeps one open past the drain.
        let deadline = std::time::Instant::now() + DRAIN;
        for _ in 0..2 {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if eof_rx.recv_timeout(left).is_err() {
                break;
            }
        }
        for pump in &pumps {
            pump.settle();
        }
        if let Ok(mut c) = children.lock() {
            c.pid_of.remove(&id);
        }
        let _ = send(&writer, &Reply::Exited { id, code, signal });
    });
    Ok(())
}

/// Bytes one read of an output pipe takes.
const PUMP_CHUNK: usize = 64 << 10;

/// The thread that forwards one output pipe of a step, as the step's end sees it. The worker reads only as fast as
/// it can store, so what a step printed last may still be here when the step is gone.
struct Pump {
    pipe: Arc<File>,
    progress: Arc<Progress>,
}

#[derive(Default)]
struct Progress {
    /// Set before bytes are taken off the pipe, cleared once they are sent: a pipe seen empty while this is clear
    /// has nothing on its way.
    busy: AtomicBool,
    /// Bytes sent; `u64::MAX` once the thread is done.
    sent: AtomicU64,
}

impl Pump {
    fn start(pipe: File, writer: Writer, id: u32, stream: Stream, eof: mpsc::Sender<()>) -> Pump {
        let pump = Pump {
            pipe: Arc::new(pipe),
            progress: Arc::default(),
        };
        let (pipe, progress) = (Arc::clone(&pump.pipe), Arc::clone(&pump.progress));
        thread::spawn(move || {
            let mut buf = vec![0u8; PUMP_CHUNK];
            loop {
                wait_readable(&pipe);
                progress.busy.store(true, Ordering::SeqCst);
                let n = match (&*pipe).read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let reply = Reply::Output {
                    id,
                    stream,
                    bytes: buf[..n].to_vec(),
                };
                if send(&writer, &reply).is_err() {
                    break;
                }
                progress.sent.fetch_add(n as u64, Ordering::SeqCst);
                progress.busy.store(false, Ordering::SeqCst);
            }
            progress.sent.store(u64::MAX, Ordering::SeqCst);
            let _ = eof.send(());
        });
        pump
    }

    /// Returns once everything that was in the pipe when this was called has been sent. What a background child
    /// that still holds the pipe writes afterwards is not waited for.
    fn settle(&self) {
        let sent = || self.progress.sent.load(Ordering::SeqCst);
        // One chunk more than the pipe holds: the one the thread may have in hand.
        let enough = sent().saturating_add(self.pending() + PUMP_CHUNK as u64);
        while (self.pending() > 0 || self.progress.busy.load(Ordering::SeqCst)) && sent() < enough {
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// Bytes waiting in the pipe.
    fn pending(&self) -> u64 {
        let mut waiting: libc::c_int = 0;
        // SAFETY: `pipe` is open and `waiting` is the int FIONREAD writes.
        let rc = unsafe { libc::ioctl(self.pipe.as_raw_fd(), libc::FIONREAD as _, &mut waiting) };
        if rc < 0 {
            return 0;
        }
        u64::try_from(waiting).unwrap_or(0)
    }
}

/// Blocks until a read of `pipe` would return at once, with bytes, its end or an error.
fn wait_readable(pipe: &File) {
    let mut poll = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll` is one valid pollfd for the call. A failure leaves the wait to the read itself.
    unsafe { libc::poll(&mut poll, 1, -1) };
}

/// PID 1's reaper: every child and orphan ends here; a step's end goes to its waiter.
fn reap(children: &Arc<Mutex<Children>>) {
    loop {
        let mut status = 0;
        // SAFETY: `info` is a writable `siginfo_t`, for which all zeroes is a value. `WNOWAIT` leaves the child
        // to be reaped below.
        let (rc, pid) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let rc = libc::waitid(libc::P_ALL, 0, &mut info, libc::WEXITED | libc::WNOWAIT);
            (rc, info.si_pid())
        };
        if rc < 0 {
            // ECHILD: nothing to reap yet.
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        // A start holds the table until its child is in it. One that never got to run its program is reaped by the
        // standard library before that, which panics when somebody else took it.
        let running = {
            let mut table = children.lock().unwrap_or_else(PoisonError::into_inner);
            // SAFETY: waitpid with a valid status pointer.
            if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } <= 0 {
                continue;
            }
            engine::reaped(pid);
            table.by_pid.remove(&pid)
        };
        if let Some(running) = running {
            let ended = if libc::WIFEXITED(status) {
                (Some(libc::WEXITSTATUS(status)), None)
            } else if libc::WIFSIGNALED(status) {
                (None, Some(libc::WTERMSIG(status)))
            } else {
                (None, None)
            };
            let _ = running.done.send(ended);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// A pipe a background child still holds, whose bytes a slow worker has not taken yet: the step's end waits for
    /// them, and for nothing written after it.
    #[test]
    fn the_end_of_a_step_waits_for_what_it_printed_and_not_for_a_background_child() {
        use std::os::unix::net::UnixStream;
        // Every pipe holds this much, however many pages the account has left for them.
        const HALF: usize = 4096;
        let (mut worker, guest) = UnixStream::pair().unwrap();
        let writer: Writer = Arc::new(Mutex::new(File::from(OwnedFd::from(guest))));
        let (read, mut held) = io::pipe().unwrap();
        let (eof, _eof) = mpsc::channel();
        let pump = Pump::start(
            File::from(OwnedFd::from(read)),
            Arc::clone(&writer),
            1,
            Stream::Stdout,
            eof,
        );
        // Nobody reads the worker's end yet and another reply is being written: nothing can be sent.
        let other = writer.lock().unwrap();
        // The first half ends up in the thread's hand, the second stays in the pipe.
        held.write_all(&[7u8; HALF]).unwrap();
        held.write_all(&[7u8; HALF]).unwrap();
        let (ended_tx, ended) = mpsc::channel();
        thread::spawn(move || {
            pump.settle();
            let _ = ended_tx.send(pump);
        });
        assert!(
            ended.recv_timeout(Duration::from_millis(300)).is_err(),
            "the step ended before its output was sent"
        );
        drop(other);
        let mut got = 0;
        while got < 2 * HALF {
            match agent::read::<Reply>(&mut worker).unwrap() {
                Some(Reply::Output { bytes, .. }) => got += bytes.len(),
                other => panic!("unexpected {other:?}"),
            }
        }
        // The pipe is still open: only its emptiness ends the wait.
        let pump = ended.recv_timeout(Duration::from_secs(10)).unwrap();
        pump.settle();
        drop(held);
    }

    /// Without root the child may not enter the job's root, so no start here gets to run its program.
    #[test]
    fn a_start_that_fails_after_the_fork_is_an_error_and_the_reaper_leaves_it_alone() {
        let children = Arc::new(Mutex::new(Children::default()));
        let reaper = Arc::clone(&children);
        thread::spawn(move || reap(&reaper));
        let writer: Writer = Arc::new(Mutex::new(File::open("/dev/null").unwrap()));
        for id in 0..500 {
            let exec = Exec {
                id,
                argv: vec!["/no/such/program".into()],
                env: Vec::new(),
                root: "/".into(),
                workdir: "/no/such/directory".into(),
                user: String::new(),
            };
            assert!(start(exec, &writer, &children, &mut HashMap::new()).is_err());
        }
        assert!(children.lock().unwrap().by_pid.is_empty());
    }

    #[test]
    fn a_socket_or_fifo_is_named_in_the_archive_and_does_not_end_it() {
        use std::os::unix::net::UnixStream;
        let dir = std::env::temp_dir().join(format!("sentinel-agent-get-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        std::fs::write(dir.join("dist/report"), "fresh").unwrap();
        for (name, kind) in [("socket", libc::S_IFSOCK), ("fifo", libc::S_IFIFO)] {
            let path =
                std::ffi::CString::new(dir.join("dist").join(name).to_str().unwrap()).unwrap();
            // SAFETY: `path` is NUL-terminated.
            assert_eq!(unsafe { libc::mknod(path.as_ptr(), kind | 0o600, 0) }, 0);
        }
        let (mut worker, guest) = UnixStream::pair().unwrap();
        let writer: Writer = Arc::new(Mutex::new(File::from(OwnedFd::from(guest))));
        let sent = get(
            &writer,
            dir.to_str().unwrap(),
            &["dist".into(), "dist/socket".into()],
            false,
        );
        std::fs::remove_dir_all(&dir).unwrap();
        sent.unwrap();
        let mut bytes = Vec::new();
        loop {
            match agent::read::<Reply>(&mut worker).unwrap() {
                Some(Reply::Data(data)) => bytes.extend(data),
                Some(Reply::End) => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        let mut entries: Vec<_> = tar::Archive::new(&bytes[..])
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let name = entry.path().unwrap().display().to_string();
                (name, entry.header().entry_type())
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            entries,
            [
                ("dist".to_owned(), tar::EntryType::Directory),
                ("dist/fifo".to_owned(), tar::EntryType::Fifo),
                ("dist/report".to_owned(), tar::EntryType::Regular),
                ("dist/socket".to_owned(), tar::EntryType::Fifo),
                ("dist/socket".to_owned(), tar::EntryType::Fifo),
            ]
        );
    }

    #[test]
    fn tmp_follows_the_scratch_disk_not_a_fixed_figure() {
        assert_eq!(tmp_size(3 * GIB, 8 * GIB), 3 * GIB);
        assert_eq!(tmp_size(GIB - 30 * MIB, 8 * GIB), GIB - 30 * MIB);
        assert_eq!(tmp_size(200 * GIB, 400 * GIB), 200 * GIB);
    }

    #[test]
    fn tmp_is_never_more_than_the_guest_has_in_memory() {
        assert_eq!(tmp_size(10 * GIB, 2 * GIB), 2 * GIB);
        assert_eq!(tmp_size(GIB, 576 * MIB), 576 * MIB);
    }

    #[test]
    fn a_disk_below_the_floor_gets_the_floor_unless_memory_is_smaller() {
        assert_eq!(tmp_size(0, GIB), MIN_TMP_BYTES);
        assert_eq!(tmp_size(MIN_TMP_BYTES - 1, GIB), MIN_TMP_BYTES);
        assert_eq!(tmp_size(MIN_TMP_BYTES, GIB), MIN_TMP_BYTES);
        assert_eq!(tmp_size(0, 32 * MIB), 32 * MIB);
    }

    #[test]
    fn this_machines_scratch_and_memory_can_be_measured() {
        assert!(scratch_capacity("/").unwrap() > 0);
        assert!(memory_capacity().unwrap() > 0);
        assert!(scratch_capacity("/does/not/exist").is_err());
    }

    #[test]
    fn the_network_comes_from_the_command_line_or_is_absent() {
        let line = "console=ttyS0 quiet sentinel.ip=10.211.0.2/30 sentinel.gw=10.211.0.1 sentinel.dns=192.0.2.53";
        assert_eq!(
            parse_net(line),
            Some(NetConfig {
                addr: [10, 211, 0, 2],
                prefix: 30,
                gateway: [10, 211, 0, 1],
            })
        );
        // No interface was given, or the line is not a usable one: nothing is configured.
        assert_eq!(parse_net("console=ttyS0 quiet"), None);
        assert_eq!(parse_net("sentinel.ip=10.211.0.2/30"), None);
        assert_eq!(
            parse_net("sentinel.ip=10.211.0.2 sentinel.gw=10.211.0.1"),
            None
        );
        assert_eq!(
            parse_net("sentinel.ip=10.211.0.2/0 sentinel.gw=10.211.0.1"),
            None
        );
        assert_eq!(
            parse_net("sentinel.ip=10.211.0.2/31 sentinel.gw=10.211.0.1"),
            None
        );
        assert_eq!(
            parse_net("sentinel.ip=nope/30 sentinel.gw=10.211.0.1"),
            None
        );
    }

    #[test]
    fn prefixes_become_masks() {
        assert_eq!(netmask(30), [255, 255, 255, 252]);
        assert_eq!(netmask(24), [255, 255, 255, 0]);
        assert_eq!(netmask(1), [128, 0, 0, 0]);
    }

    #[test]
    fn addresses_are_stored_in_network_order() {
        let sin = sockaddr_in([10, 211, 0, 2]);
        assert_eq!(sin.sin_addr.s_addr.to_ne_bytes(), [10, 211, 0, 2]);
        assert_eq!(i32::from(sin.sin_family), libc::AF_INET);
    }
    /// In the namespaces of a rootless Podman, where its account may mount the same file systems as the guest.
    #[test]
    #[ignore = "needs rootless Podman: SENTINEL_PODMAN_TESTS=1"]
    fn a_program_can_open_a_terminal_in_what_the_guest_adds_to_dev() {
        const HERE: &str = "SENTINEL_TEST_DEV";
        let Some(dev) = std::env::var_os(HERE) else {
            let dir = tempfile::tempdir().unwrap();
            // The kernel's own node, which gives way.
            std::fs::write(dir.path().join("ptmx"), "").unwrap();
            let name = std::thread::current().name().unwrap().to_owned();
            let ran = Command::new("podman")
                // Without the option it would take the store away from the containers of a worker beside it.
                .args([
                    "--transient-store",
                    "unshare",
                    "unshare",
                    "--mount",
                    "--ipc",
                ])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture", "--ignored"])
                .env(HERE, dir.path())
                .output()
                .unwrap();
            assert!(ran.status.success(), "{ran:?}");
            assert!(String::from_utf8_lossy(&ran.stdout).contains("1 passed"));
            return;
        };
        let dev = dev.into_string().unwrap();
        devices(&dev, Some(0)).unwrap();
        let ptmx = File::options()
            .read(true)
            .write(true)
            .open(format!("{dev}/ptmx"))
            .unwrap();
        let (mut number, unlock) = (0, 0);
        // SAFETY: the descriptor is open, and both calls get a pointer to a live integer.
        unsafe {
            assert_eq!(libc::ioctl(ptmx.as_raw_fd(), libc::TIOCSPTLCK, &unlock), 0);
            assert_eq!(
                libc::ioctl(ptmx.as_raw_fd(), libc::TIOCGPTN, &mut number),
                0
            );
        }
        let terminal = std::fs::metadata(format!("{dev}/pts/{number}")).unwrap();
        assert_eq!((number, terminal.mode() & 0o777), (0, 0o620));
        let ptmx = std::fs::metadata(format!("{dev}/ptmx")).unwrap();
        assert_eq!(ptmx.mode() & 0o777, 0o666);
        assert!(std::fs::metadata(format!("{dev}/mqueue")).unwrap().is_dir());
        assert!(Path::new(&format!("{dev}/fd/0")).exists());
    }

    #[test]
    fn terminals_get_the_group_of_the_image() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        assert_eq!(tty_group(root), None);
        std::fs::create_dir(dir.path().join("etc")).unwrap();
        let write = |text: &str| std::fs::write(dir.path().join("etc/group"), text).unwrap();
        write("root:x:0:\nttyd:x:9:\ntty:x:5:build\n");
        assert_eq!(tty_group(root), Some(5));
        write("root:x:0:\n");
        assert_eq!(tty_group(root), None);
    }

    #[test]
    fn an_image_user_resolves_against_the_images_own_account_files() {
        let root = std::env::temp_dir().join(format!("sentinel-agent-user-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(
            root.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nbuild:x:1000:100::/home/build:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(
            root.join("etc/group"),
            "root:x:0:\nusers:x:100:\nci:x:200:build\n",
        )
        .unwrap();
        let root_str = root.to_str().unwrap();
        let ids = |spec: &str| {
            resolve_identity(root_str, spec)
                .unwrap()
                .map(|i| (i.uid, i.gid, i.groups))
        };
        assert_eq!(ids(""), None);
        assert_eq!(ids("root"), None);
        assert_eq!(ids("0:0"), None);
        assert_eq!(ids("build"), Some((1000, 100, vec![100, 200])));
        assert_eq!(ids("1000"), Some((1000, 100, vec![100, 200])));
        assert_eq!(ids("build:ci"), Some((1000, 200, vec![200])));
        // No passwd entry: the numeric id stands on its own, with the given (or root) group.
        assert_eq!(ids("65534:65534"), Some((65534, 65534, vec![65534])));
        assert_eq!(ids("65534"), Some((65534, 0, vec![0])));
        assert!(resolve_identity(root_str, "nobody-here").is_err());
        assert!(resolve_identity(root_str, "build:missing").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
