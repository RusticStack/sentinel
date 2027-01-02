//! The Docker engine of a job that asks for one.
//!
//! Its programs come on a drive of their own (`/dev/vdc`, read-only), but it runs in the job's file system: a path that a
//! step gives to `docker run -v` is then the one the step sees. What it stores is on the scratch disk, so the job's
//! declared disk bounds it, and it runs in the job's cgroup, so the job's memory does.

use std::{
    env::consts::ARCH,
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, fs::symlink, net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Command, Stdio},
    sync::{
        Mutex, OnceLock, PoisonError,
        atomic::{AtomicI32, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_protocol::agent;

use super::{CGROUP_ROOT, Children, JOB_ROOT, console, cstr, mount};

/// Where the job sees the engine's programs.
const HOME: &str = "/run/sentinel-engine";
/// The engine's image in it.
const IMAGE: &str = "/run/sentinel-engine/image";
const SOCKET: &str = "/run/docker.sock";
const LOG: &str = "/scratch/engine.log";
const DATA: &str = "/job/var/lib/docker";
/// Where the Docker client looks for its plugins.
const PLUGIN_DIRS: [&str; 4] = [
    "/usr/local/libexec/docker/cli-plugins",
    "/usr/local/lib/docker/cli-plugins",
    "/usr/libexec/docker/cli-plugins",
    "/usr/lib/docker/cli-plugins",
];
/// Where images keep the certificates they trust: Debian and Alpine, then Fedora and its relatives.
const CERTIFICATES: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
];
/// A guest has no IPv6, and its kernel no IPv6 tables for `iptables-nft`.
const CONFIG: &str = r#"{"ip6tables": false}"#;

struct Engine {
    /// Whether everything was killed since the engine last started.
    killed: bool,
}

static ENGINE: OnceLock<Mutex<Engine>> = OnceLock::new();
/// The engine's process, and 0 once it was reaped.
static PID: AtomicI32 = AtomicI32::new(0);

/// Whether this guest has the engine's drive.
pub fn wanted() -> bool {
    super::cmdline_value(agent::ENGINE_ARG).is_some()
}

/// Lays out what the engine needs. Called once at boot, after the job's root is mounted.
pub fn prepare() -> io::Result<()> {
    let at = |path: &str| format!("{JOB_ROOT}{path}");
    mount("/dev/vdc", "/engine", "ext4", libc::MS_RDONLY, "")?;
    std::fs::create_dir_all("/scratch/docker")?;
    // An overlay cannot lie on another one, so the images are kept beside the job's overlay and not in it.
    mount("/scratch/docker", DATA, "", libc::MS_BIND, "")?;
    mount("/engine", &at(IMAGE), "", libc::MS_BIND, "")?;
    std::fs::create_dir_all(at(&format!("{HOME}/bin")))?;
    std::fs::write(at(&format!("{HOME}/daemon.json")), CONFIG)?;
    // The only programs of the engine that are not static: they bring their loader and libraries along.
    for name in ["iptables", "ip6tables"] {
        let path = at(&format!("{HOME}/bin/{name}"));
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nexec {IMAGE}/lib/ld-musl-{ARCH}.so.1 --library-path {IMAGE}/lib:{IMAGE}/usr/lib \
                 {IMAGE}/usr/sbin/xtables-nft-multi {name} \"$@\"\n"
            ),
        )?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    }
    offer_client()?;
    // Clients look in /var/run, which is /run in nearly every image.
    let run = at("/var/run");
    if Path::new(&run).symlink_metadata().is_err() {
        std::fs::create_dir_all(at("/var"))?;
        symlink("/run", &run)?;
    } else if !Path::new(&run).is_symlink() {
        symlink(SOCKET, format!("{run}/docker.sock"))?;
    }
    // A cgroup hands controllers down only while it holds no process, so the steps have one of their own.
    for dir in ["", "/job"] {
        hand_down(&format!("{CGROUP_ROOT}{dir}"))?;
    }
    // The caches are mounted below it while the engine runs already, and have to reach the engine's namespace too.
    mount("none", JOB_ROOT, "", libc::MS_REC | libc::MS_SHARED, "")?;
    let _ = ENGINE.set(Mutex::new(Engine { killed: false }));
    Ok(())
}

fn hand_down(cgroup: &str) -> io::Result<()> {
    let all = std::fs::read_to_string(format!("{cgroup}/cgroup.controllers"))?;
    let all: Vec<String> = all.split_whitespace().map(|c| format!("+{c}")).collect();
    std::fs::write(format!("{cgroup}/cgroup.subtree_control"), all.join(" "))
}

/// Gives the job the Docker client with Compose and Buildx, and certificates, each unless the image has its own.
fn offer_client() -> io::Result<()> {
    let has = |dirs: &[&str], name: &str| {
        dirs.iter().any(|dir| {
            Path::new(&format!("{JOB_ROOT}{dir}/{name}"))
                .symlink_metadata()
                .is_ok()
        })
    };
    let link = |dir: &str, name: &str, from: &str| {
        std::fs::create_dir_all(format!("{JOB_ROOT}{dir}"))?;
        symlink(
            format!("{IMAGE}{from}/{name}"),
            format!("{JOB_ROOT}{dir}/{name}"),
        )
    };
    if !has(&["/usr/local/bin", "/usr/bin", "/bin"], "docker") {
        link("/usr/local/bin", "docker", "/usr/local/bin")?;
    }
    // The client asks registries for tokens itself. An image's own certificates may include the one of a registry in its
    // network, so they stay.
    if !CERTIFICATES.iter().any(|path| {
        Path::new(&format!("{JOB_ROOT}{path}"))
            .symlink_metadata()
            .is_ok()
    }) {
        link("/etc/ssl/certs", "ca-certificates.crt", "/etc/ssl/certs")?;
    }
    for plugin in ["docker-buildx", "docker-compose"] {
        if !has(&PLUGIN_DIRS, plugin) {
            link(PLUGIN_DIRS[0], plugin, PLUGIN_DIRS[0])?;
        }
    }
    Ok(())
}

/// The engine was among the processes that were just killed.
pub fn killed() {
    if let Some(engine) = ENGINE.get() {
        engine.lock().unwrap_or_else(PoisonError::into_inner).killed = true;
    }
}

pub fn reaped(pid: i32) {
    let _ = PID.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// Returns once the engine answers, and starts it when it does not run. Does nothing in a guest without one.
pub fn ensure(children: &Mutex<Children>, limit: Duration) -> io::Result<()> {
    let Some(engine) = ENGINE.get() else {
        return Ok(());
    };
    let mut engine = engine.lock().unwrap_or_else(PoisonError::into_inner);
    let deadline = Instant::now() + limit;
    if engine.killed || PID.load(Ordering::Acquire) == 0 {
        if engine.killed {
            forget_containers()?;
        }
        start(children)?;
        engine.killed = false;
    } else if answers() {
        return Ok(());
    }
    loop {
        if answers() {
            // Whatever user the image has may use it: the guest is the border, and nobody else is in it.
            let socket = format!("{JOB_ROOT}{SOCKET}");
            return std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666));
        }
        let ended = PID.load(Ordering::Acquire) == 0;
        if ended || Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "the Docker engine {}: {}",
                if ended { "ended" } else { "does not answer" },
                last_lines()
            )));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// The engine starts containers with a restart policy, plugins and Swarm services again by itself. Killing all
/// processes means that nothing of an earlier step still runs, so it must not bring those back. Images, volumes and
/// networks stay.
fn forget_containers() -> io::Result<()> {
    let run = format!("{JOB_ROOT}/run");
    for path in [
        format!("{DATA}/containers"),
        format!("{DATA}/plugins"),
        format!("{DATA}/swarm"),
        format!("{run}/docker"),
    ] {
        match std::fs::remove_dir_all(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    for file in ["docker.pid", "docker.sock"] {
        match std::fs::remove_file(format!("{run}/{file}")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn start(children: &Mutex<Children>) -> io::Result<()> {
    let log = File::create(LOG)?;
    // A new one for every start: the engine hands controllers down in it, and after that no process can join it.
    static STARTS: AtomicU32 = AtomicU32::new(0);
    let cgroup = format!(
        "{CGROUP_ROOT}/job/docker{}",
        STARTS.fetch_add(1, Ordering::Relaxed)
    );
    std::fs::create_dir_all(format!("{cgroup}/init"))?;
    let procs = |of: &str| {
        std::fs::OpenOptions::new()
            .write(true)
            .open(format!("{of}/cgroup.procs"))
    };
    let (own, leaf) = (procs(&cgroup)?, procs(&format!("{cgroup}/init"))?);
    let mounts = Mounts::new()?;
    let mut command = Command::new(format!("{IMAGE}/usr/local/bin/dockerd"));
    command
        .args(["--config-file", &format!("{HOME}/daemon.json")])
        .args(["--host", &format!("unix://{SOCKET}")])
        .env_clear()
        .env("HOME", "/root")
        .env(
            "PATH",
            format!("{HOME}/bin:{IMAGE}/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        )
        .env("XTABLES_LIBDIR", format!("{IMAGE}/usr/lib/xtables"))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // SAFETY: only async-signal-safe calls between fork and exec; everything they use was made before.
    unsafe {
        command.pre_exec(move || {
            // The namespace is rooted where the process is, and what hands controllers down may hold no process.
            join(&own)?;
            check(libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWCGROUP))?;
            join(&leaf)?;
            mounts.enter()?;
            check(libc::setsid())
        });
    }
    // The reaper takes no child before the start has returned, as for a step.
    let _table = children.lock().unwrap_or_else(PoisonError::into_inner);
    let child = command.spawn()?;
    PID.store(child.id() as i32, Ordering::Release);
    Ok(())
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn join(procs: &File) -> io::Result<()> {
    // SAFETY: a write of one byte from a static string to an open file.
    if unsafe { libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) } != 1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The strings of the mounts the engine makes for itself, allocated before the fork.
struct Mounts {
    job: CString,
    here: CString,
    slash: CString,
    kind: CString,
    cgroup: CString,
}

impl Mounts {
    fn new() -> io::Result<Mounts> {
        Ok(Mounts {
            job: cstr(JOB_ROOT)?,
            here: cstr(".")?,
            slash: cstr("/")?,
            kind: cstr("cgroup2")?,
            cgroup: cstr(CGROUP_ROOT)?,
        })
    }

    /// Makes the job's root the root of this process's mount namespace. A `chroot` alone is not enough: joining the mount
    /// namespace of a container, as `docker exec` and every health check do, begins at the namespace's root, and that
    /// would be the guest's initramfs. What is mounted in the job's root later comes along, and nothing goes back.
    fn enter(&self) -> io::Result<()> {
        let none = std::ptr::null();
        // SAFETY: every pointer is null or a live NUL-terminated string of this structure.
        unsafe {
            let (here, slash) = (self.here.as_ptr(), self.slash.as_ptr());
            let follows = libc::MS_REC | libc::MS_SLAVE;
            check(libc::mount(none, slash, none, follows, none.cast()))?;
            check(libc::chdir(self.job.as_ptr()))?;
            check(libc::mount(here, slash, none, libc::MS_MOVE, none.cast()))?;
            check(libc::chroot(here))?;
            check(libc::chdir(slash))?;
            // A volume may ask for shared propagation, which needs a shared root.
            let shared = libc::MS_REC | libc::MS_SHARED;
            check(libc::mount(none, slash, none, shared, none.cast()))?;
            check(libc::mount(
                self.kind.as_ptr(),
                self.cgroup.as_ptr(),
                self.kind.as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                none.cast(),
            ))
        }
    }
}

fn answers() -> bool {
    let ask = || -> io::Result<bool> {
        let mut socket = UnixStream::connect(format!("{JOB_ROOT}{SOCKET}"))?;
        let limit = Some(Duration::from_secs(5));
        socket.set_read_timeout(limit)?;
        socket.set_write_timeout(limit)?;
        socket.write_all(b"GET /_ping HTTP/1.0\r\n\r\n")?;
        let mut status = [0; 12];
        socket.read_exact(&mut status)?;
        Ok(status.ends_with(b" 200"))
    };
    ask().unwrap_or(false)
}

/// The end of the engine's log, for the message of a start that failed.
fn last_lines() -> String {
    let log = std::fs::read(LOG).unwrap_or_else(|e| {
        console(&format!("sentinel-agent: the engine's log: {e}"));
        Vec::new()
    });
    let tail = &log[log.len().saturating_sub(2048)..];
    String::from_utf8_lossy(tail).trim().to_owned()
}
