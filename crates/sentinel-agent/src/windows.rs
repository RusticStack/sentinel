//! The agent of a Windows machine: a service of the system account that serves the worker over TCP.
//!
//! It listens before any code of a job is in the machine, takes its port for itself alone and never opens it again: when it
//! ends, the worker sees the attempt end. Only before anybody has claimed the machine does it make room for the agent of a
//! worker that is newer than its image, which then runs as its child. A step runs as the user of the image's desktop session, so that it can open
//! windows, in one job object with all other steps. What the worker does to files is done as that user too: a link the job
//! left leads nowhere the job could not go itself, and the files belong to it.
//!
//! The worker names places as in a Linux guest. `/job/workspace` there is `C:\workspace` here.

use std::{
    collections::HashMap,
    fs,
    io::{self, BufReader},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    os::windows::io::{AsRawHandle, AsRawSocket, FromRawSocket, OwnedSocket},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    ptr::null_mut,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sentinel_protocol::{
    agent::{self, Reply, Request, Stream, auth},
    step_summary,
};
use windows_sys::Win32::{
    Foundation::SYSTEMTIME,
    Networking::WinSock,
    System::{IO::DeviceIoControl, SystemInformation::SetSystemTime},
};

use crate::{
    stream::{Writer, get, put, send, tell},
    touched::Noted,
};

mod service;
mod steps;

use steps::{Steps, User};

/// What the worker's paths begin with, and where that is.
const JOB_ROOT: &str = "/job";
const DRIVE: &str = "C:\\";
/// How long a caller may take to say who it is, and how many may be saying it at once. A job can dial this port too.
const INTRODUCTION: Duration = Duration::from_secs(5);
const MAX_UNKNOWN: usize = 16;
/// How long after the machine's start its user may take to be signed in.
const SIGN_IN: Duration = Duration::from_secs(120);
/// How far the clock may be from what the worker set it to when that was read back.
const CLOCK_SLACK: Duration = Duration::from_secs(1);

/// How long Windows may take to notice that its machine is a copy.
const RENEWAL: Duration = Duration::from_secs(5);

/// The argument of an agent that runs in the place of the image's own.
const NEWER_ARG: &str = "newer";
/// How long the port may stay taken by the connections of the agent before this one.
const PORT_FREE: Duration = Duration::from_secs(20);

pub fn main() {
    let ended = if std::env::args().nth(1).as_deref() == Some(NEWER_ARG) {
        run(false)
    } else {
        service::run(|| run(true))
    };
    if let Err(e) = ended {
        eprintln!("sentinel-agent: {e}");
        std::process::exit(1);
    }
}

/// Serves until the machine ends, or as long as the agent does that this one is exchanged for.
fn run(renewable: bool) -> io::Result<()> {
    let program = std::env::current_exe()?;
    let own = auth::Program {
        hash: blake3::hash(&fs::read(&program)?),
        renewable,
    };
    let since = Instant::now();
    let listener = loop {
        match listen() {
            Err(_) if !renewable && since.elapsed() < PORT_FREE => {
                thread::sleep(Duration::from_millis(20));
            }
            listener => break listener?,
        }
    };
    // Only the system may write beside the agent.
    let newer = program.with_file_name("newer").join("sentinel-agent.exe");
    serve_all(&listener, DRIVE.into(), User::Session, own, &newer)?;
    drop(listener);
    let ended = Command::new(newer)
        .arg(NEWER_ARG)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Err(io::Error::other(format!("the newer agent ended: {ended}")))
}

/// The parts of a machine that its connections share.
struct Machine {
    /// Where the worker's paths are.
    root: PathBuf,
    key: OnceLock<auth::Key>,
    own: auth::Program,
    /// Whether the agent that takes this one's place is there.
    exchanged: AtomicBool,
    /// `seed_version` when the last connection ended, or zero: what the snapshot of this machine has, which is made after it.
    seed: AtomicU64,
    steps: Arc<Steps>,
}

/// Serves every connection. It returns when the program of another agent is at `newer`.
fn serve_all(
    listener: &TcpListener,
    root: PathBuf,
    user: User,
    own: auth::Program,
    newer: &Path,
) -> io::Result<()> {
    let machine = Arc::new(Machine {
        root,
        key: OnceLock::new(),
        own,
        exchanged: AtomicBool::new(false),
        seed: AtomicU64::new(0),
        steps: Arc::new(Steps::new(user)?),
    });
    let unknown = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            // One caller that went away again is no reason to end.
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if machine.exchanged.load(Ordering::SeqCst) {
            return Ok(());
        }
        if unknown.fetch_add(1, Ordering::SeqCst) >= MAX_UNKNOWN {
            unknown.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (machine, unknown) = (Arc::clone(&machine), Arc::clone(&unknown));
        let (newer, here) = (newer.to_owned(), listener.local_addr()?.port());
        thread::spawn(move || {
            let known = introduce(stream, &machine);
            unknown.fetch_sub(1, Ordering::SeqCst);
            match known {
                Ok((stream, auth::Entered::Worker)) => {
                    let _ = serve(stream, &machine);
                    machine.seed.store(seed_version(), Ordering::SeqCst);
                }
                Ok((mut stream, auth::Entered::Newer(program))) => {
                    let ready = install(&newer, &program).and_then(|()| auth::taken(&mut stream));
                    drop(stream);
                    if ready.is_ok() {
                        machine.exchanged.store(true, Ordering::SeqCst);
                        // The loop above waits for a connection.
                        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, here));
                    }
                }
                Err(_) => {}
            }
        });
    }
}

fn install(at: &Path, program: &[u8]) -> io::Result<()> {
    if let Some(dir) = at.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(at, program)
}

/// The agent's port, which no other process can bind as well, whatever options it sets.
fn listen() -> io::Result<TcpListener> {
    let port = u16::try_from(agent::PORT).map_err(io::Error::other)?;
    listen_on(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
}

fn listen_on(address: SocketAddrV4) -> io::Result<TcpListener> {
    // The standard library starts Winsock with its first socket.
    drop(std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?);
    let check = |rc: i32| match rc {
        // SAFETY: a plain question about this thread's last call.
        WinSock::SOCKET_ERROR => Err(io::Error::from_raw_os_error(unsafe {
            WinSock::WSAGetLastError()
        })),
        _ => Ok(()),
    };
    // SAFETY: no pointer is handed over that must hold anything.
    let raw = unsafe {
        WinSock::WSASocketW(
            WinSock::AF_INET.into(),
            WinSock::SOCK_STREAM,
            WinSock::IPPROTO_TCP,
            std::ptr::null(),
            0,
            WinSock::WSA_FLAG_OVERLAPPED | WinSock::WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == WinSock::INVALID_SOCKET {
        check(WinSock::SOCKET_ERROR)?;
    }
    // SAFETY: `raw` is a fresh socket that nothing else owns.
    let socket = unsafe { OwnedSocket::from_raw_socket(raw as _) };
    let raw = socket.as_raw_socket() as WinSock::SOCKET;
    let alone = 1i32;
    // SAFETY: the option is one integer of the size given.
    check(unsafe {
        WinSock::setsockopt(
            raw,
            WinSock::SOL_SOCKET,
            WinSock::SO_EXCLUSIVEADDRUSE,
            (&raw const alone).cast(),
            size_of::<i32>() as i32,
        )
    })?;
    let at = WinSock::SOCKADDR_IN {
        sin_family: WinSock::AF_INET,
        sin_port: address.port().to_be(),
        sin_addr: WinSock::IN_ADDR {
            S_un: WinSock::IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(address.ip().octets()),
            },
        },
        sin_zero: [0; 8],
    };
    // SAFETY: `at` is an address of the size given.
    check(unsafe { WinSock::bind(raw, (&raw const at).cast(), size_of_val(&at) as i32) })?;
    // SAFETY: `raw` is a bound socket.
    check(unsafe { WinSock::listen(raw, MAX_UNKNOWN as i32) })?;
    Ok(TcpListener::from(socket))
}

fn introduce(mut stream: TcpStream, machine: &Machine) -> io::Result<(TcpStream, auth::Entered)> {
    stream.set_nodelay(true)?;
    // Each read may take this long. There are at most three, but for a program, which nobody sends once a job is here.
    stream.set_read_timeout(Some(INTRODUCTION))?;
    stream.set_write_timeout(Some(INTRODUCTION))?;
    let entered = auth::accept(&mut stream, &machine.key, &machine.own)?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok((stream, entered))
}

fn answer(result: io::Result<()>, what: &str) -> Reply {
    match result {
        Ok(()) => Reply::Done,
        Err(e) => Reply::Failed {
            message: format!("{what}: {e}"),
        },
    }
}

fn serve(stream: TcpStream, machine: &Machine) -> io::Result<()> {
    let writer: Writer = Arc::new(Mutex::new(stream.try_clone()?));
    let mut reader = BufReader::with_capacity(agent::CHUNK, stream);
    match agent::read::<Request>(&mut reader)? {
        Some(Request::Hello { .. }) => {}
        other => return Err(io::Error::other(format!("expected Hello, got {other:?}"))),
    }
    machine.steps.wait_for_user(SIGN_IN)?;
    // Every step writes a file of its own here, and no program makes the directory first.
    let summaries = place(&machine.root, &format!("{JOB_ROOT}{}", step_summary::MOUNT))?;
    machine.steps.as_user(|| fs::create_dir_all(summaries))?;
    send(
        &writer,
        &Reply::Ready {
            version: agent::VERSION,
            kernel: "windows".into(),
        },
    )?;
    // By the worker's own names of the trees.
    let mut noted: HashMap<String, Noted> = HashMap::new();
    while let Some(request) = agent::read::<Request>(&mut reader)? {
        let steps = &machine.steps;
        let at = |path: &str| place(&machine.root, path);
        match request {
            Request::Note { root } => {
                let taken = steps.as_user(|| Noted::take(&at(&root)?));
                let what = format!("note {root}");
                let reply = answer(taken.map(|now| drop(noted.insert(root, now))), &what);
                send(&writer, &reply)?;
            }
            Request::Touched { root } => steps.as_user(|| {
                tell(&writer, &noted, &root, |before, out| {
                    before.write_touched(&at(&root)?, out)
                })
            })?,
            Request::Changes { root } => steps.as_user(|| {
                tell(&writer, &noted, &root, |before, out| {
                    before.pack_changes(&at(&root)?, out).map(drop)
                })
            })?,
            Request::Put { root } => {
                let result = steps.as_user(|| put(&mut reader, at(&root)));
                send(&writer, &answer(result, &format!("put {root}")))?;
            }
            Request::Get { root, paths, links } => {
                let sent = steps.as_user(|| get(&writer, &at(&root)?, &paths, links));
                if sent.is_err() {
                    send(&writer, &answer(sent, &format!("get {root}")))?;
                }
            }
            // No job on Windows can ask for one.
            Request::Engine => send(&writer, &Reply::Done)?,
            Request::Exec(exec) => {
                let id = exec.id;
                if let Err(e) = steps.start(&exec, &machine.root, &writer) {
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
            // Windows has no signal that a program in another session would notice, so there is no polite stop.
            Request::Signal { .. } => steps.end_all()?,
            Request::SignalAll { .. } => {
                send(&writer, &answer(steps.end_all(), "stop"))?;
            }
            Request::KillStrays => {
                let cleared = steps.end_all();
                send(&writer, &answer(cleared, "processes left by earlier steps"))?;
            }
            Request::OomKills => send(&writer, &Reply::OomKills(steps.out_of_memory()))?,
            Request::Resume { realtime_ns, .. } => {
                let ready = set_clock(realtime_ns).and_then(|()| {
                    // Windows takes no entropy from a program. It renews its own when it sees that this is a copy.
                    renewed(machine.seed.load(Ordering::SeqCst), RENEWAL, seed_version)
                });
                send(&writer, &answer(ready, "resume"))?;
            }
            Request::MemoryLimit { bytes } => {
                send(&writer, &answer(steps.limit_memory(bytes), "memory limit"))?;
            }
            Request::WaitIdle { timeout_ms } => {
                let idle = steps.wait_idle(Duration::from_millis(timeout_ms.into()));
                send(&writer, &Reply::Idle(idle))?;
            }
            Request::Wipe { dirs } => {
                let wiped = steps.as_user(|| dirs.iter().try_for_each(|dir| wipe(&at(dir)?)));
                send(&writer, &answer(wiped, "wipe"))?;
            }
            // Cloud Hypervisor's guests get their caches as copies.
            Request::Caches { .. } => send(
                &writer,
                &Reply::Failed {
                    message: "there is no drive with caches in a Windows machine".into(),
                },
            )?,
            Request::Disposable => send(&writer, &answer(trust_disk(), "disk"))?,
            Request::Shutdown => {
                let asked = std::process::Command::new("C:\\Windows\\System32\\shutdown.exe")
                    .args(["/s", "/t", "0", "/f"])
                    .status();
                send(&writer, &answer(asked.map(drop), "shutdown"))?;
            }
            Request::Hello { .. } | Request::Data(_) | Request::End => {
                return Err(io::Error::other("unexpected frame"));
            }
        }
    }
    Ok(())
}

/// Has Windows take its disk for one that loses nothing without power. It then no longer waits until the disk has confirmed
/// what was written, and each of these confirmations is a commit of the host's file system.
fn trust_disk() -> io::Result<()> {
    /// `IOCTL_DISK_SET_CACHE_SETTING` of `ntdddisk.h`.
    const SET: u32 = 0x7C0E4;
    /// `DISK_CACHE_SETTING` there.
    #[repr(C)]
    struct Setting {
        version: u32,
        state: i32,
        power_protected: bool,
    }
    let setting = Setting {
        version: size_of::<Setting>() as u32,
        state: 0,
        power_protected: true,
    };
    // A machine has one disk.
    let disk = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\PhysicalDrive0")?;
    let mut returned = 0;
    // SAFETY: the disk is open, `setting` has the size given and outlives the call, and nothing is given back.
    let set = unsafe {
        DeviceIoControl(
            disk.as_raw_handle(),
            SET,
            (&raw const setting).cast(),
            size_of_val(&setting) as u32,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    match set {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Where a path of the worker's is in this machine.
fn place(root: &Path, path: &str) -> io::Result<PathBuf> {
    let below = Path::new(path)
        .strip_prefix(JOB_ROOT)
        .map_err(|_| io::Error::other(format!("{path}: outside the job root")))?;
    // A drive, a stream of a file and a device all need a colon.
    if path.contains(':')
        || !below
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(io::Error::other(format!("{path}: not a plain path")));
    }
    Ok(root.join(below))
}

/// Empties a directory; a missing one is empty.
fn wipe(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    for entry in entries {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else if let Err(e) = fs::remove_file(entry.path()) {
            // A link to a directory goes as a directory does.
            if !kind.is_symlink() {
                return Err(e);
            }
            fs::remove_dir(entry.path())?;
        }
    }
    Ok(())
}

/// How often Windows has renewed the seed of all its random numbers. Every process compares it before it uses its own.
fn seed_version() -> u64 {
    // `RNGSeedVersion` of `KUSER_SHARED_DATA`, whose address and layout are the same in every Windows since 10.
    let at = std::ptr::with_exposed_provenance::<u64>(0x7FFE_0000 + 0x250);
    // SAFETY: the system maps this page readable into every process, and the field is aligned.
    unsafe { at.read_volatile() }
}

/// Waits until the seed is another than `before`: until then every copy of this machine draws the same numbers.
fn renewed(before: u64, limit: Duration, now: impl Fn() -> u64) -> io::Result<()> {
    if before == 0 {
        return Err(io::Error::other(
            "nobody saw the machine before its snapshot",
        ));
    }
    let deadline = Instant::now() + limit;
    while now() == before {
        if Instant::now() >= deadline {
            return Err(io::Error::other("Windows did not renew its random numbers"));
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// Sets the clock and looks whether it took it.
fn set_clock(realtime_ns: u64) -> io::Result<()> {
    let wanted = UNIX_EPOCH + Duration::from_nanos(realtime_ns);
    let time = civil(realtime_ns);
    // SAFETY: `time` is a valid `SYSTEMTIME`.
    if unsafe { SetSystemTime(&time) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let now = SystemTime::now();
    let off = now
        .duration_since(wanted)
        .unwrap_or_else(|earlier| earlier.duration());
    if off > CLOCK_SLACK {
        return Err(io::Error::other(format!(
            "the clock is {} s off after it was set",
            off.as_secs()
        )));
    }
    Ok(())
}

/// The date and time of day in UTC, by Howard Hinnant's `civil_from_days`.
fn civil(realtime_ns: u64) -> SYSTEMTIME {
    let millis = realtime_ns / 1_000_000;
    let (days, millis) = (millis / 86_400_000, millis % 86_400_000);
    let shifted = days + 719_468;
    let (era, of_era) = (shifted / 146_097, shifted % 146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let shifted_month = (5 * of_year + 2) / 153;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    SYSTEMTIME {
        wYear: (year + era * 400 + u64::from(month <= 2)) as u16,
        wMonth: month as u16,
        // The call takes no notice of it.
        wDayOfWeek: 0,
        wDay: (of_year - (153 * shifted_month + 2) / 5 + 1) as u16,
        wHour: (millis / 3_600_000) as u16,
        wMinute: (millis / 60_000 % 60) as u16,
        wSecond: (millis / 1000 % 60) as u16,
        wMilliseconds: (millis % 1000) as u16,
    }
}

#[cfg(test)]
mod tests;
