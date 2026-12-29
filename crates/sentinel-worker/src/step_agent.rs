//! The worker's end of the agent that is the first process of every container ([`sentinel_protocol::agent`]).
//!
//! The container inherits one end of a socket pair, so there is no path and no listener another process could reach. What
//! comes back over it is one job's word about itself: replies are bounded, only the step that runs can end, and a
//! connection that is over is a failure of the sandbox, never a result.

use std::{
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{FileExt, PermissionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_protocol::{
    agent::{self, Exec, Reply, Request},
    logs::Stream,
};

use crate::{Error, Result, process};

/// Names the agent's executable where it does not lie beside this one: tests, and a worker run from a build.
pub const PROGRAM_VAR: &str = "SENTINEL_AGENT";

/// How long the output of a step that ended may stay open: a process it left in the background can hold it for good.
const DRAIN: Duration = Duration::from_millis(500);
/// Bytes one read of a step's output takes: what a pipe holds.
const CHUNK: usize = 64 << 10;
/// The longest reply: the reason a step could not start.
const MAX_REPLY: usize = 4 << 10;
/// How long the agent may take to accept a request. It reads nothing else, so only a container that is stuck needs it.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a cancel is looked for where a step has one.
const CANCEL_POLL: Duration = Duration::from_millis(100);

/// The static executable that is the first process of every sandbox: beside the worker's own, unless
/// [`PROGRAM_VAR`] names it.
pub fn program() -> &'static Path {
    static PROGRAM: OnceLock<PathBuf> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        std::env::var_os(PROGRAM_VAR)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                Some(
                    std::env::current_exe()
                        .ok()?
                        .with_file_name("sentinel-agent"),
                )
            })
            .unwrap_or_else(|| PathBuf::from("sentinel-agent"))
    })
}

#[derive(Debug)]
pub(crate) struct StepAgent {
    link: Mutex<Link>,
    /// The agent's process. The runtime's monitor keeps the other end of the socket open for as long as it lives, so
    /// the end of the connection alone comes late.
    process: Option<OwnedFd>,
    /// The container's `memory.events`.
    memory: Option<File>,
}

#[derive(Debug)]
struct Link {
    socket: UnixStream,
    received: Vec<u8>,
    last: u32,
}

/// What a step is started with.
pub(crate) struct Step<'a> {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub workdir: String,
    /// Its standard input, which must fit into a pipe. Nothing reads as an empty one.
    pub input: Option<&'a [u8]>,
    pub deadline: Instant,
    pub cancel: Option<&'a AtomicBool>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
    TimedOut,
    Canceled,
    /// The container ended, or its agent did not keep to the protocol.
    Lost,
}

/// How a step ended, and the last of what it wrote.
pub(crate) struct Ended {
    pub end: End,
    /// Whether the kernel killed a process of the container for memory meanwhile, as far as it was seen.
    pub oom: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Lets the container `command` creates in one call inherit the agent's end of a new connection. The command is given
/// [`arguments`] before the image and [`agent::container_args`] after it.
pub(crate) fn attach(command: &mut Command) -> Result<StepAgent> {
    let (socket, theirs) = UnixStream::pair()?;
    socket.set_write_timeout(Some(SEND_TIMEOUT))?;
    let theirs = OwnedFd::from(theirs);
    // SAFETY: only async-signal-safe calls between fork and exec. `theirs` lives in the closure, so it stays open until
    // the command is dropped, and only its copy survives the exec.
    unsafe {
        command.pre_exec(move || {
            let rc = if theirs.as_raw_fd() == agent::CONTAINER_SOCKET {
                libc::fcntl(theirs.as_raw_fd(), libc::F_SETFD, 0)
            } else {
                libc::dup2(theirs.as_raw_fd(), agent::CONTAINER_SOCKET)
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(StepAgent {
        link: Mutex::new(Link {
            socket,
            received: Vec::new(),
            last: 0,
        }),
        process: None,
        memory: None,
    })
}

/// What makes `podman run` start the agent as the container's first process and hand it the connection.
pub(crate) fn arguments() -> [String; 5] {
    [
        "--preserve-fds=1".into(),
        "--volume".into(),
        format!("{}:{}:ro", program().display(), agent::CONTAINER_PATH),
        "--entrypoint".into(),
        agent::CONTAINER_PATH.into(),
    ]
}

impl StepAgent {
    /// Watches the container's first process, so that its end is noticed at once, and the kills in its cgroup. Their count
    /// is gone moments after the first process, and Podman 4.9 with crun never says that memory was the reason.
    pub fn watch(&mut self, pid: i32, cgroup: Option<&Path>) {
        self.memory = cgroup.and_then(|cgroup| File::open(cgroup.join("memory.events")).ok());
        // SAFETY: a plain syscall; a non-negative result is a new descriptor this owns.
        self.process = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0) as RawFd;
            (fd >= 0).then(|| OwnedFd::from_raw_fd(fd))
        };
    }

    /// Runs one step to its end. `kill` ends its processes when its time is up.
    pub fn run(
        &self,
        step: Step<'_>,
        sink: Option<&process::Sink>,
        kill: &dyn Fn(),
    ) -> Result<Ended> {
        let mut link = self.link.lock().unwrap_or_else(|p| p.into_inner());
        link.last = link.last.wrapping_add(1);
        let id = link.last;
        let stdin = input(step.input)?;
        let (mut stdout, stdout_end) = Output::new(Stream::Stdout)?;
        let (mut stderr, stderr_end) = Output::new(Stream::Stderr)?;
        let request = Request::Exec(Exec {
            id,
            argv: step.argv,
            env: step.env,
            workdir: step.workdir,
            root: String::new(),
            user: String::new(),
        });
        let sent = link.send(&request, &[&stdin, &stdout_end, &stderr_end]);
        // Only the step's processes hold these now, so the output ends with them.
        drop((stdin, stdout_end, stderr_end));
        let mut buffer = vec![0; CHUNK];
        // Reading it is also what makes the next change wake this up.
        let before = self.memory.as_ref().and_then(|file| oom_kills(file).ok());
        let (mut memory, mut oom) = (self.memory.as_ref().filter(|_| before.is_some()), false);
        let mut end = sent.is_err().then_some(End::Lost);
        let mut until = if end.is_some() {
            Instant::now()
        } else {
            step.deadline
        };
        loop {
            let now = Instant::now();
            let mut ended = None;
            if end.is_none() {
                if step.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    ended = Some(End::Canceled);
                } else if now >= until {
                    kill();
                    ended = Some(End::TimedOut);
                }
            } else if stdout.settled(now >= until) && stderr.settled(now >= until) {
                break;
            }
            let running = end.is_none() && ended.is_none();
            let mut wait = [
                stdout.fd(),
                stderr.fd(),
                if running { link.socket.as_raw_fd() } else { -1 },
                match &self.process {
                    Some(process) if running => process.as_raw_fd(),
                    _ => -1,
                },
                match memory {
                    Some(memory) if running => memory.as_raw_fd(),
                    _ => -1,
                },
            ]
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            // A file of the kernel is always readable; what changed is told apart by this.
            wait[4].events = libc::POLLPRI;
            if ended.is_none() {
                let mut left = until.saturating_duration_since(now);
                if step.cancel.is_some() && running {
                    left = left.min(CANCEL_POLL);
                }
                poll(&mut wait, Some(left))?;
            }
            for (output, wait) in [&mut stdout, &mut stderr].into_iter().zip(&wait) {
                if wait.revents != 0 {
                    output.read(&mut buffer, sink);
                }
            }
            if let Some(file) = memory
                && (wait[4].revents != 0 || wait[3].revents != 0)
            {
                match oom_kills(file) {
                    Ok(kills) => oom |= Some(kills) > before,
                    Err(_) => memory = None,
                }
            }
            // Its last word may have come with its end.
            if wait[2].revents != 0 || wait[3].revents != 0 {
                ended = match link.reply(id) {
                    Ok(Some(Reply::Exited { code, signal, .. })) => {
                        Some(End::Exited { code, signal })
                    }
                    Ok(Some(Reply::Failed { message })) => {
                        return Err(Error::Runtime(format!("the step did not start: {message}")));
                    }
                    Ok(None) if wait[3].revents == 0 => None,
                    Ok(_) | Err(_) => Some(End::Lost),
                };
            }
            if let Some(ended) = ended {
                end = Some(ended);
                until = Instant::now() + DRAIN;
                stdout.owe();
                stderr.owe();
            }
        }
        buffer.fill(0);
        core::hint::black_box(&mut buffer);
        let late = [stdout.pipe.take(), stderr.pipe.take()];
        if late.iter().any(Option::is_some) {
            discard(late);
        }
        Ok(Ended {
            end: end.unwrap_or(End::Lost),
            oom,
            stdout: stdout.tail.into_bytes(),
            stderr: stderr.tail.into_bytes(),
        })
    }
}

/// The count in a `memory.events` that stays open.
pub(crate) fn oom_kills(events: &File) -> io::Result<u64> {
    let mut text = [0; 512];
    let read = events.read_at(&mut text, 0)?;
    Ok(str::from_utf8(&text[..read])
        .ok()
        .and_then(|text| text.lines().find_map(|line| line.strip_prefix("oom_kill ")))
        .and_then(|kills| kills.trim().parse().ok())
        .unwrap_or(0))
}

fn poll(wait: &mut [libc::pollfd], limit: Option<Duration>) -> io::Result<()> {
    // Rounded up: a rest of less than a millisecond is not waited for in a busy loop.
    let limit = limit.map_or(-1, |limit| {
        i32::try_from(limit.as_micros().div_ceil(1000)).unwrap_or(i32::MAX)
    });
    // SAFETY: `wait` is a slice of that many entries.
    if unsafe { libc::poll(wait.as_mut_ptr(), wait.len() as libc::nfds_t, limit) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        for entry in wait {
            entry.revents = 0;
        }
    }
    Ok(())
}

fn nonblocking(file: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: a plain flag of an open file.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn input(bytes: Option<&[u8]>) -> io::Result<OwnedFd> {
    let Some(bytes) = bytes else {
        return Ok(File::open("/dev/null")?.into());
    };
    let (reader, mut writer) = io::pipe()?;
    if bytes.len() > CHUNK {
        // SAFETY: a plain size of an open pipe. Where it is refused the write below fails.
        unsafe {
            libc::fcntl(
                writer.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                bytes.len() as libc::c_int,
            )
        };
    }
    nonblocking(&writer)?;
    writer.write_all(bytes)?;
    Ok(reader.into())
}

/// The worker's end of one of a step's output pipes.
struct Output {
    stream: Stream,
    pipe: Option<File>,
    tail: process::Tail,
    /// What was in the pipe when the step ended: it is the step's, however long the log takes to accept it.
    owed: usize,
}

impl Output {
    fn new(stream: Stream) -> io::Result<(Output, OwnedFd)> {
        let (reader, writer) = io::pipe()?;
        // A job can take bytes out of its own pipe, and this must not wait for them.
        nonblocking(&reader)?;
        let writer = File::from(OwnedFd::from(writer));
        // A step may run as another user than the owner of the pipe, and opens `/dev/stdout` by name.
        writer.set_permissions(Permissions::from_mode(0o622))?;
        Ok((
            Output {
                stream,
                pipe: Some(File::from(OwnedFd::from(reader))),
                tail: process::Tail::new(),
                owed: 0,
            },
            writer.into(),
        ))
    }

    fn fd(&self) -> RawFd {
        self.pipe.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    fn settled(&self, late: bool) -> bool {
        self.pipe.is_none() || (late && self.owed == 0)
    }

    fn owe(&mut self) {
        let mut held: libc::c_int = 0;
        // SAFETY: the request writes one int; without a pipe it fails and leaves it.
        unsafe { libc::ioctl(self.fd(), libc::FIONREAD, &mut held) };
        self.owed = usize::try_from(held).unwrap_or(0);
    }

    fn read(&mut self, buffer: &mut [u8], sink: Option<&process::Sink>) {
        let Some(pipe) = &mut self.pipe else { return };
        match pipe.read(buffer) {
            Ok(n) if n > 0 => {
                if let Some(sink) = sink {
                    sink(self.stream, &buffer[..n]);
                }
                self.tail.push(&buffer[..n]);
                self.owed = self.owed.saturating_sub(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.owed = 0,
            Ok(_) | Err(_) => self.pipe = None,
        }
    }
}

/// Reads on for nobody: a process a step left in the background would die of a closed pipe, and later steps may need it.
/// The pipes end with the container at the latest.
fn discard(mut pipes: [Option<File>; 2]) {
    let _ = std::thread::Builder::new()
        .name("sentinel-late-out".into())
        .stack_size(64 << 10)
        .spawn(move || {
            let mut buffer = [0; 4096];
            while pipes.iter().any(Option::is_some) {
                let mut wait = [&pipes[0], &pipes[1]].map(|pipe| libc::pollfd {
                    fd: pipe.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                    events: libc::POLLIN,
                    revents: 0,
                });
                if poll(&mut wait, None).is_err() {
                    return;
                }
                for (pipe, wait) in pipes.iter_mut().zip(&wait) {
                    if wait.revents != 0
                        && let Some(open) = pipe
                        && match open.read(&mut buffer) {
                            Ok(n) => n == 0,
                            Err(e) => e.kind() != io::ErrorKind::WouldBlock,
                        }
                    {
                        *pipe = None;
                    }
                }
            }
        });
}

impl Link {
    /// Sends a request with the files that go with it.
    fn send(&mut self, request: &Request, files: &[&OwnedFd; 3]) -> io::Result<()> {
        let frame = agent::encode(request).map_err(|e| io::Error::other(format!("{e:?}")))?;
        let files = files.map(AsRawFd::as_raw_fd);
        // Aligned as a control message has to be, and larger than one of three descriptors.
        let mut control = [0u64; 8];
        let mut part = libc::iovec {
            iov_base: frame.as_ptr().cast_mut().cast(),
            iov_len: frame.len(),
        };
        // SAFETY: every pointer in `message` is to a live local with the length beside it, and `control` has room for the
        // one header and its descriptors.
        let sent = unsafe {
            let mut message: libc::msghdr = std::mem::zeroed();
            message.msg_iov = &mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(size_of_val(&files) as u32) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size_of_val(&files) as u32) as _;
            libc::CMSG_DATA(header)
                .cast::<[RawFd; 3]>()
                .write_unaligned(files);
            loop {
                let n = libc::sendmsg(self.socket.as_raw_fd(), &message, libc::MSG_NOSIGNAL);
                if n >= 0 {
                    break n as usize;
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        };
        self.socket.write_all(&frame[sent..])
    }

    /// What the agent says about step `id`, as far as it has come. The end of an earlier step, which was given up, is
    /// passed over.
    fn reply(&mut self, id: u32) -> io::Result<Option<Reply>> {
        loop {
            while let Some((prefix, body)) = self.received.split_first_chunk::<4>() {
                let len = agent::body_len(*prefix)
                    .ok()
                    .filter(|len| *len <= MAX_REPLY)
                    .ok_or_else(|| io::Error::other("oversized reply"))?;
                let Some(body) = body.get(..len) else { break };
                let reply: Reply =
                    agent::decode(body).map_err(|e| io::Error::other(format!("{e:?}")))?;
                self.received.drain(..4 + len);
                match reply {
                    Reply::Exited { id: of, .. } if of != id => {}
                    reply => return Ok(Some(reply)),
                }
            }
            let mut bytes = [0u8; 512];
            // SAFETY: `bytes` is writable for its length.
            let n = unsafe {
                libc::recv(
                    self.socket.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            match n {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                1.. => self.received.extend_from_slice(&bytes[..n as usize]),
                _ => {
                    let error = io::Error::last_os_error();
                    match error.kind() {
                        io::ErrorKind::WouldBlock => return Ok(None),
                        io::ErrorKind::Interrupted => {}
                        _ => return Err(error),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{assert_matches, thread};

    use super::*;

    /// An agent that takes one request and then does what `then` says.
    fn against(then: impl FnOnce(UnixStream) + Send + 'static) -> Result<Ended> {
        let (socket, mut theirs) = UnixStream::pair().unwrap();
        let agent = thread::spawn(move || {
            let request: Request = agent::read(&mut theirs).unwrap().unwrap();
            assert_matches!(request, Request::Exec(Exec { id: 1, .. }));
            then(theirs);
        });
        let client = StepAgent {
            link: Mutex::new(Link {
                socket,
                received: Vec::new(),
                last: 0,
            }),
            process: None,
            memory: None,
        };
        let ended = client.run(
            Step {
                argv: vec!["true".into()],
                env: Vec::new(),
                workdir: "/".into(),
                input: None,
                deadline: Instant::now() + Duration::from_secs(30),
                cancel: None,
            },
            None,
            &|| {},
        );
        drop(client);
        agent.join().unwrap();
        ended
    }

    fn exited(id: u32, code: i32) -> Reply {
        Reply::Exited {
            id,
            code: Some(code),
            signal: None,
        }
    }

    #[test]
    fn only_the_step_that_runs_can_end_and_a_lost_connection_is_no_result() {
        let passed = End::Exited {
            code: Some(0),
            signal: None,
        };
        let ended = against(|mut socket| {
            agent::write(&mut socket, &exited(0, 9)).unwrap();
            let frame = agent::encode(&exited(1, 0)).unwrap();
            socket.write_all(&frame[..5]).unwrap();
            thread::sleep(Duration::from_millis(50));
            socket.write_all(&frame[5..]).unwrap();
        });
        assert_eq!(ended.unwrap().end, passed);
        // Its word counts when it came before the end of the connection, and nothing else does.
        assert_eq!(against(drop).unwrap().end, End::Lost);
        let ended = against(|mut socket| {
            let frame = agent::encode(&exited(1, 0)).unwrap();
            socket.write_all(&frame[..frame.len() - 1]).unwrap();
        });
        assert_eq!(ended.unwrap().end, End::Lost);
        for bytes in [&[0xff; 4][..], &[1, 0, 0, 0, 0xff]] {
            let ended = against(|mut socket| {
                socket.write_all(bytes).unwrap();
                // Open until the worker has made up its mind.
                let _ = socket.read(&mut [0]);
            });
            assert_eq!(ended.unwrap().end, End::Lost);
        }
        let failed = against(|mut socket| {
            let message = "no such file".to_owned();
            agent::write(&mut socket, &Reply::Failed { message }).unwrap();
        });
        assert_matches!(failed.err(), Some(Error::Runtime(ref why)) if why.contains("no such file"));
    }
}
