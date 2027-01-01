//! The first process of a job's container. It starts the steps the worker sends over a socket it inherited, reports how each
//! ended, and reaps what loses its parent. A step's output goes straight to the worker: its pipes arrive with the request.
//!
//! The job runs as the same user, so everything here is out of its reach by other means: the socket is close-on-exec, and a
//! process that is not dumpable cannot be traced, nor its descriptors or memory opened, without a capability no job has.
//! When the worker is gone the socket ends, this process with it, and the kernel kills the rest of the container.

use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::FileExt,
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Command, ExitStatus, Stdio},
};

use sentinel_protocol::agent::{self, Exec, Reply, Request};

/// A step's standard input, output and error.
const STEP_FILES: usize = 3;

pub fn main() -> ! {
    std::process::exit(match serve() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sentinel-agent: {e}");
            1
        }
    })
}

/// Stands in for `catatonit -P` where a machine lacks that: the first process of a pod, which has nothing to do but to be
/// there until it is told to end, and to reap what may become its child.
pub fn pause() -> ! {
    let mut signal = 0;
    // SAFETY: children of a process that ignores this signal leave nothing to reap.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    // SAFETY: `set` is initialized by `sigemptyset` before it is read, and both live until the calls return.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for ends in [libc::SIGTERM, libc::SIGINT] {
            libc::sigaddset(&mut set, ends);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        while libc::sigwait(&set, &mut signal) != 0 {}
    }
    std::process::exit(0)
}

fn serve() -> io::Result<()> {
    // SAFETY: the worker's runtime hands exactly this descriptor over, and nothing else here owns it.
    let mut socket = UnixStream::from(unsafe { OwnedFd::from_raw_fd(agent::CONTAINER_SOCKET) });
    check(set_close_on_exec(&socket))?;
    // Before this process stops being dumpable, which takes the file away from it.
    let score = OomScore::open();
    // SAFETY: a plain flag of this process.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })?;
    let mut signals = signals()?;
    let mut running: Option<(i32, u32)> = None;
    loop {
        let mut wait = [socket.as_raw_fd(), signals.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: `wait` is an array of that many entries.
        match check(unsafe { libc::poll(wait.as_mut_ptr(), wait.len() as libc::nfds_t, -1) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            polled => polled?,
        };
        if wait[1].revents != 0 {
            if asked_to_end(&mut signals)? {
                return Ok(());
            }
            while let Some((pid, status)) = reap() {
                if let Some((_, id)) = running.take_if(|(of, _)| *of == pid) {
                    agent::write(
                        &mut socket,
                        &Reply::Exited {
                            id,
                            code: status.code(),
                            signal: status.signal(),
                        },
                    )?;
                }
            }
        }
        if wait[0].revents != 0 {
            let Some((request, files)) = receive(&mut socket)? else {
                return Ok(());
            };
            let (Request::Exec(exec), Ok(files)) = (request, files.try_into()) else {
                return Err(io::Error::other("unexpected request"));
            };
            let id = exec.id;
            let [stdin, stdout, stderr]: [OwnedFd; STEP_FILES] = files;
            let mut said = File::from(stderr.try_clone()?);
            match start(exec, [stdin, stdout, stderr], &score) {
                // One that is still running was given up by the worker, which has killed it.
                Ok(pid) => running = Some((pid, id)),
                Err(e) => {
                    let (code, why) = crate::not_started(&e);
                    // The pipe is new and holds more than this. The worker may have closed its end.
                    let _ = said.write_all(why.as_bytes());
                    agent::write(
                        &mut socket,
                        &Reply::Exited {
                            id,
                            code: Some(code),
                            signal: None,
                        },
                    )?;
                }
            }
        }
    }
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

fn set_close_on_exec(file: &impl AsRawFd) -> libc::c_int {
    // SAFETY: a plain flag of an open descriptor.
    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) }
}

/// A child that ended and the requests to end come through a descriptor, so one thread waits for everything.
fn signals() -> io::Result<File> {
    // SAFETY: `set` is initialized by `sigemptyset` before it is read; the new descriptor is owned by the File alone.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGCHLD, libc::SIGTERM, libc::SIGINT] {
            libc::sigaddset(&mut set, signal);
        }
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            std::ptr::null_mut(),
        ))?;
        let fd = check(libc::signalfd(
            -1,
            &set,
            libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
        ))?;
        Ok(File::from_raw_fd(fd))
    }
}

/// Takes the signals that are waiting; whether one of them asks the container to end.
fn asked_to_end(signals: &mut File) -> io::Result<bool> {
    const SIZE: usize = size_of::<libc::signalfd_siginfo>();
    let mut end = false;
    let mut info = [0; SIZE];
    loop {
        match signals.read(&mut info) {
            // `ssi_signo` is the first field.
            Ok(SIZE) => {
                let signal = u32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
                end |= signal != libc::SIGCHLD as u32;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(end),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(_) => return Err(io::Error::other("short signal")),
            Err(e) => return Err(e),
        }
    }
}

fn reap() -> Option<(i32, ExitStatus)> {
    let mut status = 0;
    // SAFETY: `status` is writable.
    let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
    (pid > 0).then(|| (pid, ExitStatus::from_raw(status)))
}

/// One request and the files that came with it; nothing once the worker has closed its end.
fn receive(socket: &mut UnixStream) -> io::Result<Option<(Request, Vec<OwnedFd>)>> {
    let mut prefix = [0u8; 4];
    let mut files = Vec::new();
    let mut have = 0;
    while have < prefix.len() {
        let n = receive_some(socket, &mut prefix[have..], &mut files)?;
        if n == 0 {
            return Ok(None);
        }
        have += n;
    }
    let len = agent::body_len(prefix).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut body = vec![0; len];
    socket.read_exact(&mut body)?;
    let request = agent::decode(&body).map_err(|e| io::Error::other(format!("{e:?}")))?;
    Ok(Some((request, files)))
}

fn receive_some(
    socket: &UnixStream,
    bytes: &mut [u8],
    files: &mut Vec<OwnedFd>,
) -> io::Result<usize> {
    // Aligned as a control message has to be, with room for more files than a step is given.
    let mut control = [0u64; 8];
    let mut part = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: every pointer in `message` is to a live local with the length beside it. The kernel wrote the control
    // messages `CMSG_*` walks, and each descriptor in them is new and owned by nothing else.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        let n = loop {
            let n = libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC);
            if n >= 0 {
                break n as usize;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        };
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let held = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                for i in 0..held / size_of::<RawFd>() {
                    files.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        Ok(n)
    }
}

fn start(exec: Exec, files: [OwnedFd; STEP_FILES], score: &OomScore) -> io::Result<i32> {
    let (program, args) = exec
        .argv
        .split_first()
        .ok_or_else(|| io::Error::other("empty command"))?;
    if !Path::new(&exec.workdir).is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("its working directory {} is not there", exec.workdir),
        ));
    }
    let [stdin, stdout, stderr] = files.map(Stdio::from);
    let given = exec.env.iter().rfind(|(name, _)| name == "PATH");
    let path = given
        .map(|(_, path)| path.into())
        .or_else(|| std::env::var_os("PATH"));
    let path = exec.tools.onto(path.as_deref());
    let mut command = Command::new(program);
    command
        .args(args)
        // On top of the image's, which this process was started with.
        .envs(exec.env)
        .envs(path.map(|path| ("PATH", path)))
        .current_dir(&exec.workdir)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(|| {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            check(libc::sigprocmask(
                libc::SIG_SETMASK,
                &none,
                std::ptr::null_mut(),
            ))?;
            check(libc::setsid())?;
            Ok(())
        });
    }
    score.raise();
    let child = command.spawn();
    score.lower();
    let child = child.map_err(|e| io::Error::new(e.kind(), format!("{program}: {e}")))?;
    Ok(child.id() as i32)
}

/// Makes steps go before this process when memory runs out: the kernel compares what processes use, a step's shell uses
/// little more than this does, and one kill does not always free enough. A child takes its parent's score, and cannot be
/// given one of its own: until it runs the step's program it is as closed as this process. Best effort.
struct OomScore(Option<(File, i32)>);

/// In thousandths of the memory limit.
const STEP_OOM_SCORE: i32 = 200;

impl OomScore {
    fn open() -> OomScore {
        let open = || {
            let mut file = File::options()
                .read(true)
                .write(true)
                .open("/proc/self/oom_score_adj")
                .ok()?;
            let mut text = String::new();
            file.read_to_string(&mut text).ok()?;
            Some((file, text.trim().parse().ok()?))
        };
        OomScore(open())
    }

    fn raise(&self) {
        self.set(STEP_OOM_SCORE);
    }

    fn lower(&self) {
        self.set(0);
    }

    fn set(&self, more: i32) {
        if let Some((file, own)) = &self.0 {
            let _ = file.write_all_at((own + more).min(1000).to_string().as_bytes(), 0);
        }
    }
}
