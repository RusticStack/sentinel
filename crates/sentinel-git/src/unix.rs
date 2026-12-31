use std::{
    cell::Cell,
    fs,
    io::{Read, Write},
    iter,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    slice,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;
use sentinel_pipeline::PinnedSource;
use sentinel_protocol::{
    intake::valid_ref,
    source::{Access, Credential as SourceCredential},
};

use crate::{
    Cause, Error, Merge, Result, destination,
    remote::{self, given},
};

pub const CHECKOUT_TIMEOUT: Duration = Duration::from_secs(10 * 60);
pub const MAX_PATH_BYTES: usize = 1024;
const OUTPUT_TAIL_BYTES: usize = 64 * 1024;
const CHECK: Duration = Duration::from_millis(50);
const POLL: Duration = Duration::from_millis(20);

thread_local! {
    static CANCEL: std::cell::RefCell<Option<Arc<AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}

pub fn cancel_scope<T>(cancel: Arc<AtomicBool>, f: impl FnOnce() -> T) -> T {
    let previous = CANCEL.with(|slot| slot.borrow_mut().replace(cancel));
    let out = f();
    CANCEL.with(|slot| *slot.borrow_mut() = previous);
    out
}

thread_local! {
    static FETCH_LIMIT: Cell<Option<u64>> = const { Cell::new(None) };
}

/// While `f` runs, this thread's Git commands write no file above `bytes`, and a repository that is fetched into gets no
/// more than that in packs. What needs more fails with [`Error::FetchLimit`].
pub fn fetch_limit_scope<T>(bytes: u64, f: impl FnOnce() -> T) -> T {
    let previous = FETCH_LIMIT.replace(Some(bytes));
    let out = f();
    FETCH_LIMIT.set(previous);
    out
}

thread_local! {
    static WINDOWS: Cell<bool> = const { Cell::new(false) };
}

/// Whether what this thread checks out while `f` runs goes to a Windows machine. Its files have no executable bit, and
/// Git there would call every file that has one in the commit changed.
pub fn windows_scope<T>(windows: bool, f: impl FnOnce() -> T) -> T {
    let previous = WINDOWS.replace(windows);
    let out = f();
    WINDOWS.set(previous);
    out
}

/// Git writes small files of its own beside a pack.
const LEAST_ROOM: u64 = 1 << 20;

/// The sizes of the files beside the packs in `work`, those of an interrupted fetch included.
fn packed(work: &Path) -> Result<Vec<u64>> {
    match fs::read_dir(work.join(".git/objects/pack")) {
        Ok(entries) => entries.map(|entry| Ok(entry?.metadata()?.len())).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// The kernel ends whatever the command starts, too, once it writes past `bytes` in one file.
fn limit_files(command: &mut Command, bytes: u64) {
    // SAFETY: the closure runs in the forked child before `exec` and makes only the two system calls on a structure of
    // its own stack; it allocates nothing and takes no lock.
    unsafe {
        command.pre_exec(move || {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_max = limit.rlim_max.min(bytes);
            limit.rlim_cur = limit.rlim_max;
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn canceled() -> bool {
    CANCEL.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    })
}

pub struct ExitWatch(#[cfg(target_os = "linux")] Option<std::os::fd::OwnedFd>);

impl ExitWatch {
    pub fn of(child: &Child) -> ExitWatch {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            // SAFETY: pidfd_open on our own, not yet reaped child: the pid
            // cannot have been recycled. A negative answer (no pidfd
            // support) is simply not used.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id() as libc::pid_t, 0) };
            ExitWatch((fd >= 0).then(|| {
                // SAFETY: `fd` is a fresh descriptor this call owns alone.
                unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) }
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = child;
            ExitWatch()
        }
    }

    pub fn wakes_on_exit(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.0.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn park(&self, wait: Duration) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.0 {
            use std::os::fd::AsRawFd;
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = wait.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: one valid pollfd on the stack for the duration of the
            // call; an interrupted poll simply returns early.
            unsafe {
                libc::poll(&mut poll, 1, ms);
            }
            return;
        }
        thread::sleep(wait.min(POLL));
    }
}

/// Waits for the child until `until`, and with `cancelable` only as long as a cancel may go unnoticed.
pub fn wait_step(
    child: &mut Child,
    watch: &ExitWatch,
    until: Instant,
    cancelable: bool,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    if let Some(status) = child.try_wait()? {
        return Ok(Some(status));
    }
    let now = Instant::now();
    if now < until {
        let left = until - now;
        watch.park(if cancelable { left.min(CHECK) } else { left });
    }
    child.try_wait()
}

pub(crate) fn elapsed_ns(started: Instant) -> u64 {
    started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

#[derive(Debug)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    pub fn stderr_excerpt(&self) -> String {
        self.stderr_excerpt_redacted(&[])
    }

    /// Last non-empty stderr line with every secret replaced on the raw line,
    /// before control characters are dropped and the line is cut to 200
    /// characters, so a secret straddling the cut or holding a control
    /// character cannot leave a prefix behind.
    pub fn stderr_excerpt_redacted(&self, secrets: &[String]) -> String {
        let text = String::from_utf8_lossy(&self.stderr);
        let line = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        let redacted;
        let line = if secrets
            .iter()
            .any(|s| !s.is_empty() && line.contains(s.as_str()))
        {
            let mut owned = line.to_owned();
            for secret in secrets.iter().filter(|s| !s.is_empty()) {
                owned = owned.replace(secret.as_str(), "[redacted]");
            }
            redacted = owned;
            redacted.as_str()
        } else {
            line
        };
        let mut out: String = line.chars().filter(|c| !c.is_control()).take(200).collect();
        if out.is_empty() {
            out.push_str("no diagnostic output");
        }
        out
    }
}

pub struct Credential {
    pub username: String,
    pub secret: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Checkout {
    pub sha: String,
    pub fetch_ns: u64,
    pub materialize_ns: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FetchedFile {
    pub commit: String,
    pub bytes: Vec<u8>,
}

/// Names no directory, so a `.gitconfig` a repository commits cannot configure a later Git command. Git before 2.32
/// ignores `GIT_CONFIG_GLOBAL` and is covered by this alone.
const NO_HOME: &str = "/nonexistent-sentinel-git-home";

pub(crate) fn git(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", NO_HOME)
        .env("XDG_CONFIG_HOME", NO_HOME)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C")
        .current_dir(dir);
    cmd
}

enum Capture {
    Payload(Arc<Overflow>),
    Tail,
}

struct Overflow {
    limit: usize,
    exceeded: AtomicBool,
}

fn drain(mut stream: impl Read + Send + 'static, capture: Capture) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => match &capture {
                    Capture::Payload(overflow) => {
                        if out.len() + n > overflow.limit {
                            overflow.exceeded.store(true, Ordering::Release);
                            break;
                        }
                        out.extend_from_slice(&chunk[..n]);
                    }
                    Capture::Tail => {
                        out.extend_from_slice(&chunk[..n]);
                        if out.len() > OUTPUT_TAIL_BYTES {
                            let excess = out.len() - OUTPUT_TAIL_BYTES;
                            out.drain(..excess);
                        }
                    }
                },
            }
        }
        out
    })
}

/// The signal follows the thread that spawns the helper, not the process: the thread that spawns it has to wait for it.
/// It reaches the helper itself and not what the helper starts.
pub fn die_with_parent(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `getpid` has no preconditions and cannot fail.
        let parent = unsafe { libc::getpid() };
        // SAFETY: the closure runs in the forked child before `exec` and
        // calls only `prctl` and `getppid`, both async-signal-safe; it
        // allocates nothing and takes no lock.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0,
                    0,
                    0,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}

fn kill_group(child: &mut Child) {
    // SAFETY: a plain syscall on our own child's process group id; a group
    // that already vanished makes kill fail harmlessly.
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.wait();
}

pub fn run(command: Command, deadline: Instant, what: &'static str) -> Result<Output> {
    run_capped(command, deadline, what, None)
}

pub(crate) fn run_capped(
    mut command: Command,
    deadline: Instant,
    what: &'static str,
    max_payload: Option<usize>,
) -> Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    die_with_parent(&mut command);
    if let Some(bytes) = FETCH_LIMIT.get() {
        limit_files(&mut command, bytes);
    }
    let mut child = command.spawn().map_err(|error| {
        // A working directory that is gone fails with the same number.
        let program = error.kind() == std::io::ErrorKind::NotFound
            && command.get_current_dir().is_none_or(Path::is_dir);
        if program {
            let name = command.get_program().display();
            Error::Preparation(format!("this machine has no `{name}` program"))
        } else {
            Error::Io(error)
        }
    })?;
    let overflow = max_payload.map(|limit| {
        Arc::new(Overflow {
            limit,
            exceeded: AtomicBool::new(false),
        })
    });
    let stdout = drain(
        child.stdout.take().expect("piped"),
        match &overflow {
            Some(overflow) => Capture::Payload(Arc::clone(overflow)),
            None => Capture::Tail,
        },
    );
    let stderr = drain(child.stderr.take().expect("piped"), Capture::Tail);
    let watch = ExitWatch::of(&child);
    let status = loop {
        match wait_step(&mut child, &watch, deadline, true) {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                kill_group(&mut child);
                let _ = stdout.join();
                let _ = stderr.join();
                return Err(error.into());
            }
        }
        if overflow
            .as_ref()
            .is_some_and(|o| o.exceeded.load(Ordering::Acquire))
        {
            kill_group(&mut child);
            let _ = stdout.join();
            let _ = stderr.join();
            return Err(Error::TooLarge(what));
        }
        if canceled() {
            kill_group(&mut child);
            let _ = stdout.join();
            let _ = stderr.join();
            return Err(Error::Preparation(format!("{what} canceled")));
        }
        if Instant::now() >= deadline {
            kill_group(&mut child);
            let _ = stdout.join();
            let _ = stderr.join();
            return Err(Error::Timeout(what));
        }
    };
    // Join before reading the flag: a child that exits first may leave the
    // overflowing chunk unread in the pipe until the drain thread sees it.
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    if overflow
        .as_ref()
        .is_some_and(|o| o.exceeded.load(Ordering::Acquire))
    {
        return Err(Error::TooLarge(what));
    }
    Ok(Output {
        code: status.code(),
        stdout,
        stderr,
    })
}

pub(crate) fn step(
    cmd: Command,
    deadline: Instant,
    what: &'static str,
    secrets: &[String],
) -> Result<Output> {
    let output = run(cmd, deadline, what)?;
    if output.success() {
        Ok(output)
    } else {
        let excerpt = output.stderr_excerpt_redacted(secrets);
        Err(Error::Preparation(format!("{what} failed: {excerpt}")))
    }
}

/// Like `step`, for a command that talks to a remote.
pub(crate) fn remote_step(
    cmd: Command,
    deadline: Instant,
    what: &'static str,
    secrets: &[String],
) -> Result<Output> {
    let output = run(cmd, deadline, what)?;
    if output.success() {
        Ok(output)
    } else {
        Err(remote_failure(&output, what, secrets))
    }
}

fn remote_failure(output: &Output, what: &'static str, secrets: &[String]) -> Error {
    Error::Remote {
        cause: cause(&String::from_utf8_lossy(&output.stderr)),
        what: format!("{what} failed: {}", output.stderr_excerpt_redacted(secrets)),
    }
}

/// Git says why only in words, which `LC_ALL=C` keeps the same everywhere. What is missing is looked for first and
/// the connection last, because a server that refuses something also hangs up.
fn cause(stderr: &str) -> Cause {
    const SIGNS: [(Cause, &[&str]); 5] = [
        (Cause::Unadvertised, &["unadvertised object"]),
        (Cause::ObjectMissing, &["not our ref", "not a valid object"]),
        (
            Cause::RefMissing,
            &["couldn't find remote ref", "no such remote ref"],
        ),
        (
            Cause::Auth,
            &[
                "authentication failed",
                "could not read username",
                "could not read password",
                "permission denied",
                "access denied",
                "not found",
                "returned error: 401",
                "returned error: 403",
                "host key verification failed",
            ],
        ),
        (
            Cause::Network,
            &[
                "could not resolve",
                "temporary failure in name resolution",
                "failed to connect",
                "couldn't connect",
                "connection refused",
                "connection reset",
                "connection timed out",
                "operation timed out",
                "no route to host",
                "network is unreachable",
                "returned error: 429",
                "returned error: 5",
                "ssl",
                "tls",
                "rpc failed",
                "early eof",
                "hung up unexpectedly",
                "unexpected disconnect",
            ],
        ),
    ];
    let text = stderr.to_ascii_lowercase();
    SIGNS
        .iter()
        .find(|(_, signs)| signs.iter().any(|sign| text.contains(sign)))
        .map_or(Cause::Other, |(cause, _)| *cause)
}

pub(crate) fn trim(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

pub fn valid_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64)
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.contains(':')
        && !path.contains('\\')
        && !path.contains("..")
        && path
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
        && !path.bytes().any(|b| b <= 32 || b == 127)
}

pub(crate) fn init(work: &Path, deadline: Instant) -> Result<()> {
    let mut init = git(work);
    init.args(["init", "-q", "--initial-branch=main", "."]);
    step(init, deadline, "git init", &[])?;
    if WINDOWS.get() {
        // The last word counts, and Git has just said the opposite.
        fs::OpenOptions::new()
            .append(true)
            .open(work.join(".git/config"))?
            .write_all(b"[core]\n\tfilemode = false\n")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn fetch(
    work: &Path,
    remote: &str,
    wants: &[&str],
    private: Option<&Private>,
    credential: Option<&Credential>,
    pin: Option<&str>,
    depth: Option<u32>,
    deadline: Instant,
) -> Result<()> {
    // The whole history is the absence of a depth: Git then fetches every commit it can reach.
    let deep = depth.map(|d| d.to_string());
    let extra: &[&str] = match &deep {
        Some(depth) => &["--depth", depth.as_str()],
        None => &[],
    };
    fetch_with(
        work,
        remote,
        given(remote),
        wants,
        private,
        credential,
        pin,
        extra,
        deadline,
    )
}

/// What to fetch for a commit whose ref nobody named. Git takes no pattern without a place for what it finds.
pub(crate) const EVERY_REF: [&str; 2] = [
    "+refs/heads/*:refs/sentinel/heads/*",
    "+refs/tags/*:refs/sentinel/tags/*",
];

/// To Git, a depth without a limit; unlike the absence of one it also deepens what is shallow.
const WHOLE: Option<u32> = Some(i32::MAX as u32);

/// Fetches the commit `sha` by its id. A server that Git reaches over protocol version 0 gives out only what a ref names,
/// unless `uploadpack.allowReachableSHA1InWant` is set, and an sshd that does not accept `GIT_PROTOCOL` always leads
/// there. Then the commit comes with `refs`: with the newest commit of each if that is enough, and else with the whole
/// history.
#[allow(clippy::too_many_arguments)]
fn fetch_commit(
    work: &Path,
    remote: &str,
    sha: &str,
    refs: &[&str],
    private: Option<&Private>,
    credential: Option<&Credential>,
    pin: Option<&str>,
    depth: Option<u32>,
    deadline: Instant,
) -> Result<()> {
    let ask = |wants: &[&str], depth| {
        fetch(
            work, remote, wants, private, credential, pin, depth, deadline,
        )
    };
    match ask(&[sha], depth) {
        Err(Error::Remote {
            cause: Cause::Unadvertised,
            ..
        }) => {}
        done => return done,
    }
    if refs.is_empty() {
        return Err(Error::Remote {
            cause: Cause::Unadvertised,
            what: format!(
                "the server gives out only the newest commit of a branch or tag, and none is known for {sha}; name one, or put `AcceptEnv GIT_PROTOCOL` in the server's sshd_config"
            ),
        });
    }
    let gone = || {
        let place = match refs {
            [name] => name,
            _ => "any branch or tag",
        };
        Err(Error::Remote {
            cause: Cause::NotOnRef,
            what: format!(
                "the commit {sha} is no longer on {place}, and the server gives out no other"
            ),
        })
    };
    // Counted from the tip of a ref, any other depth would leave out some of the past that was asked for.
    let first = (depth == SHALLOW).then_some(SHALLOW);
    for depth in first.into_iter().chain([WHOLE]) {
        match ask(refs, depth) {
            Err(Error::Remote {
                cause: Cause::RefMissing,
                ..
            }) => return gone(),
            fetched => fetched?,
        }
        if object_present(work, sha, deadline) {
            return Ok(());
        }
    }
    gone()
}

/// `name`, if a server can be asked for it.
fn fetchable(name: Option<&str>) -> Option<&str> {
    name.filter(|name| advertised(name) && !name.contains([':', '*']))
}

/// `name` is what stands for `remote` in the arguments: [`given`], or a remote of the scratch repository.
#[allow(clippy::too_many_arguments)]
fn fetch_with(
    work: &Path,
    remote: &str,
    name: &str,
    wants: &[&str],
    private: Option<&Private>,
    credential: Option<&Credential>,
    pin: Option<&str>,
    extra: &[&str],
    deadline: Instant,
) -> Result<()> {
    if remote.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    let mut fetch = git(work);
    let mut secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
    if let Some(credential) = credential
        && !credential.secret.is_empty()
    {
        secrets.push(credential.secret.clone());
    }
    transport(&mut fetch, remote, pin, private);
    if let Some(credential) = credential {
        remote::authenticate(&mut fetch, &credential.username, &credential.secret);
    }
    let limit = FETCH_LIMIT.get();
    if limit.is_some() {
        // Few objects would become a file each, which the limit of one file does not bound together.
        fetch.args(["-c", "fetch.unpackLimit=1"]);
    }
    fetch.args(["fetch", "-q", "--no-tags"]);
    fetch.args(extra);
    fetch.args(["--", name]);
    fetch.args(wants);
    let Some(limit) = limit else {
        return remote_step(fetch, deadline, "git fetch", &secrets).map(|_| ());
    };
    let room = limit.saturating_sub(packed(work)?.iter().sum());
    if room < LEAST_ROOM {
        return Err(Error::FetchLimit(limit));
    }
    let output = fetch_limit_scope(room, || run(fetch, deadline, "git fetch"))?;
    if output.success() {
        Ok(())
    } else if packed(work)?.contains(&room) {
        // Git does not say what ended its `index-pack`; the kernel lets a file grow to the limit exactly.
        Err(Error::FetchLimit(limit))
    } else {
        Err(remote_failure(&output, "git fetch", &secrets))
    }
}

/// Whether a fetch that leaves files out worked. One of everything needs more, so the limit ends both.
fn left_out(fetched: Result<()>) -> Result<bool> {
    match fetched {
        Ok(()) => Ok(true),
        Err(error @ Error::FetchLimit(_)) => Err(error),
        Err(_) => Ok(false),
    }
}

pub(crate) fn transport(
    cmd: &mut Command,
    remote: &str,
    pin: Option<&str>,
    private: Option<&Private>,
) {
    remote::hide(cmd, remote, pin, private.is_some_and(|p| p.ssh));
    match private {
        Some(private) => private.configure(cmd),
        None => {
            cmd.args([
                "-c",
                "http.followRedirects=false",
                "-c",
                "credential.helper=",
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.https.allow=always",
                "-c",
                "protocol.file.allow=always",
            ]);
        }
    }
}

pub(crate) fn valid_ref_name(name: &str) -> bool {
    name.starts_with("refs/")
        && name.len() <= 256
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
        && !name.contains("..")
        && !name.ends_with('/')
}

fn fetch_head(work: &Path, deadline: Instant, secrets: &[String]) -> Result<String> {
    commit_of(work, "FETCH_HEAD", deadline, secrets)
}

fn commit_of(work: &Path, name: &str, deadline: Instant, secrets: &[String]) -> Result<String> {
    let mut peel = git(work);
    peel.args(["rev-parse", "--verify", &format!("{name}^{{commit}}")]);
    let output = step(peel, deadline, "git rev-parse", secrets)?;
    let commit = trim(&output.stdout);
    if !valid_sha(&commit) {
        return Err(Error::Preparation(
            "the fetched revision is not a commit".into(),
        ));
    }
    Ok(commit)
}

fn read_path(
    work: &Path,
    commit: &str,
    path: &str,
    max_bytes: usize,
    deadline: Instant,
    secrets: &[String],
) -> Result<Vec<u8>> {
    let mut cat = git(work);
    // Whatever the path names was fetched above; only Git's own refusal may mean it does not exist.
    cat.env("GIT_NO_LAZY_FETCH", "1");
    cat.args(["cat-file", "blob", &format!("{commit}:{path}")]);
    let output = match run_capped(cat, deadline, "git cat-file", Some(max_bytes)) {
        Err(Error::TooLarge(_)) => return Err(Error::TooLarge("the file at that revision")),
        output => output?,
    };
    Ok(answered(output, secrets)?.stdout)
}

/// What a lookup of one object said: a Git that exited non-zero has no such object, and a Git that
/// was killed answered nothing.
fn answered(output: Output, secrets: &[String]) -> Result<Output> {
    match output.code {
        Some(0) => Ok(output),
        Some(_) => Err(Error::Missing),
        None => Err(Error::Preparation(format!(
            "git cat-file was killed: {}",
            output.stderr_excerpt_redacted(secrets)
        ))),
    }
}

pub fn checkout(
    workspace: &Path,
    source: &PinnedSource,
    credential: Option<&Credential>,
    timeout: Duration,
) -> Result<Checkout> {
    checkout_inner(workspace, source, credential, None, SHALLOW, timeout)
}

pub fn checkout_authorized(
    workspace: &Path,
    source: &PinnedSource,
    access: &Access,
    timeout: Duration,
) -> Result<Checkout> {
    checkout_authorized_at(workspace, source, access, SHALLOW, timeout)
}

/// The fetch depth of a checkout that asks for nothing but the pinned commit.
pub const SHALLOW: Option<u32> = Some(1);

/// A checkout of a manual source that fetches `depth` commits of the pinned revision's past, or the whole
/// reachable history when `depth` is `None`.
pub fn checkout_at(
    workspace: &Path,
    source: &PinnedSource,
    credential: Option<&Credential>,
    depth: Option<u32>,
    timeout: Duration,
) -> Result<Checkout> {
    checkout_inner(workspace, source, credential, None, depth, timeout)
}

/// A checkout of a bound source that fetches `depth` commits of the pinned revision's past, or the whole
/// reachable history when `depth` is `None`.
pub fn checkout_authorized_at(
    workspace: &Path,
    source: &PinnedSource,
    access: &Access,
    depth: Option<u32>,
    timeout: Duration,
) -> Result<Checkout> {
    if !access.validate(UnixMillis::now().0)
        || source.repo != access.binding.remote
        || source
            .ref_name
            .as_ref()
            .is_some_and(|r| !access.binding.allows(r))
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    checkout_inner(workspace, source, None, Some(access), depth, timeout)
}

/// Fetches the pinned commit by its id and compares `HEAD` with it afterwards. The ref name is provenance and never
/// decides what is checked out.
fn checkout_inner(
    workspace: &Path,
    source: &PinnedSource,
    credential: Option<&Credential>,
    access: Option<&Access>,
    depth: Option<u32>,
    timeout: Duration,
) -> Result<Checkout> {
    let deadline = Instant::now() + timeout;
    if source.repo.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    let pre_started = Instant::now();
    init(workspace, deadline)?;
    let private = access.map(|a| Private::install(workspace, a)).transpose()?;
    let pre_ns = elapsed_ns(pre_started);

    let fetch_started = Instant::now();
    // Judged before Git connects: a failure must not reveal the worker's own network to the client.
    let manual = access.is_none() && source.repo.starts_with("https://");
    let pin = if access.is_none() {
        destination::pin(&source.repo, deadline)?
    } else {
        None
    };
    let named = fetchable(source.ref_name.as_deref());
    match fetch_commit(
        workspace,
        &source.repo,
        &source.sha,
        named.as_ref().map_or(&EVERY_REF[..], slice::from_ref),
        private.as_ref(),
        credential,
        pin.as_deref(),
        depth,
        deadline,
    ) {
        Err(Error::Preparation(_) | Error::Remote { .. }) if manual => {
            return Err(Error::Preparation(destination::UNREACHABLE.into()));
        }
        fetched => fetched?,
    }
    drop(private);
    let fetch_ns = elapsed_ns(fetch_started);

    let post_started = Instant::now();
    let mut detach = git(workspace);
    detach.args(["checkout", "-q", "--detach", &source.sha]);
    step(detach, deadline, "git checkout", &[])?;

    let mut head = git(workspace);
    head.args(["rev-parse", "HEAD"]);
    let output = step(head, deadline, "git rev-parse", &[])?;
    let sha = trim(&output.stdout);
    if sha != source.sha {
        return Err(Error::Preparation(format!(
            "checkout produced {sha}, not the pinned revision"
        )));
    }
    Ok(Checkout {
        sha,
        fetch_ns,
        materialize_ns: pre_ns.saturating_add(elapsed_ns(post_started)),
    })
}

/// `ref_name` is the ref that `sha` is or was on, for a server that has to be asked for that instead. Without one such a
/// server's refusal stands: every branch and tag is more than one file is worth.
#[allow(clippy::too_many_arguments)]
pub fn file_at(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    sha: &str,
    ref_name: Option<&str>,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<FetchedFile> {
    if !valid_sha(sha) {
        return Err(Error::Preparation(
            "revision is not a full object id".into(),
        ));
    }
    if !valid_path(path) {
        return Err(Error::Preparation(
            "path is not a safe relative path".into(),
        ));
    }
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    let deadline = Instant::now() + timeout;
    scratch(work, remote)?;
    let private = access.map(|a| Private::install(work, a)).transpose()?;
    let secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
    let named = fetchable(ref_name);
    let filtered = left_out(fetch_with(
        work,
        remote,
        PARTIAL_REMOTE,
        &[sha],
        private.as_ref(),
        None,
        None,
        &["--depth", "1", "--filter=blob:none"],
        deadline,
    ))?;
    if !filtered {
        fetch_commit(
            work,
            remote,
            sha,
            named.as_slice(),
            private.as_ref(),
            None,
            None,
            SHALLOW,
            deadline,
        )?;
    }
    let commit = commit_of(work, sha, deadline, &secrets)?;
    if filtered
        && let Some(blob) = path_blob(work, &commit, path, deadline, &secrets)?
        && !object_present(work, &blob, deadline)
        && !left_out(fetch_with(
            work,
            remote,
            PARTIAL_REMOTE,
            &[&blob],
            private.as_ref(),
            None,
            None,
            &["--filter=blob:none"],
            deadline,
        ))?
    {
        fetch_commit(
            work,
            remote,
            sha,
            named.as_slice(),
            private.as_ref(),
            None,
            None,
            SHALLOW,
            deadline,
        )?;
    }
    drop(private);
    let bytes = read_path(work, &commit, path, max_bytes, deadline, &secrets)?;
    Ok(FetchedFile { commit, bytes })
}

/// The file as the first parent of `commit` has it, which `work` was left with. For the merge of a pull request that is
/// the base branch it was merged into.
pub fn file_at_parent(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    commit: &str,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<FetchedFile> {
    let parent = first_parent(work, commit, Instant::now() + timeout)?;
    file_at(
        work, remote, access, &parent, None, path, max_bytes, timeout,
    )
}

/// The remote's default branch now. `None` for a repository without a commit.
pub fn overview(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<crate::Overview>> {
    let deadline = Instant::now() + timeout;
    let Some((branch, tip)) = ask_head(work, remote, access, deadline)? else {
        return Ok(None);
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let head = branch.as_ref().map(|name| format!("refs/heads/{name}"));
    let read = file_at(
        work,
        remote,
        access,
        &tip,
        head.as_deref(),
        path,
        max_bytes,
        left,
    );
    let (commit, file) = match read {
        Ok(found) => (found.commit, Some(found.bytes)),
        Err(Error::Missing) => (tip, None),
        Err(error) => return Err(error),
    };
    let mut list = git(work);
    list.env("GIT_NO_LAZY_FETCH", "1");
    list.args(["ls-tree", "-z", "--name-only", &commit]);
    let listed = run_capped(list, deadline, "git ls-tree", Some(MAX_ROOT_BYTES))?;
    let root = listed
        .stdout
        .split(|&b| b == 0)
        .filter_map(|name| std::str::from_utf8(name).ok())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(Some(crate::Overview {
        branch,
        commit,
        file,
        root,
    }))
}

/// The remote's default branch by name. `None` when its HEAD is no branch, or a branch without a commit.
pub fn head(
    dir: &Path,
    remote: &str,
    access: Option<&Access>,
    timeout: Duration,
) -> Result<Option<String>> {
    fs::create_dir_all(dir)?;
    let found = ask_head(dir, remote, access, Instant::now() + timeout)?;
    Ok(found.and_then(|(branch, _)| branch))
}

/// The branch that HEAD is, when it is one, and the commit.
fn ask_head(
    dir: &Path,
    remote: &str,
    access: Option<&Access>,
    deadline: Instant,
) -> Result<Option<(Option<String>, String)>> {
    if remote.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    let private = access.map(|a| Private::install(dir, a)).transpose()?;
    let secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
    let mut ask = git(dir);
    transport(&mut ask, remote, None, private.as_ref());
    ask.args(["ls-remote", "--symref", "--", given(remote), "HEAD"]);
    let output = run_capped(ask, deadline, "git ls-remote", Some(64 * 1024))?;
    drop(private);
    if !output.success() {
        return Err(remote_failure(&output, "git ls-remote", &secrets));
    }
    Ok(parse_head(&String::from_utf8_lossy(&output.stdout)))
}

/// Every branch of the remote and which one is the default, in one round trip. A name that Git allows and no run could carry
/// is left out.
pub fn branches(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    timeout: Duration,
) -> Result<crate::Branches> {
    let deadline = Instant::now() + timeout;
    if remote.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    let private = access.map(|a| Private::install(work, a)).transpose()?;
    let secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
    let mut ask = git(work);
    transport(&mut ask, remote, None, private.as_ref());
    ask.args([
        "ls-remote",
        "--symref",
        "--",
        given(remote),
        "HEAD",
        "refs/heads/*",
    ]);
    let output = run_capped(ask, deadline, "git ls-remote", Some(MAX_BRANCH_BYTES))?;
    drop(private);
    if !output.success() {
        return Err(remote_failure(&output, "git ls-remote", &secrets));
    }
    let mut found = crate::Branches::default();
    for line in output.stdout.split(|&b| b == b'\n') {
        let Some((value, name)) = std::str::from_utf8(line)
            .ok()
            .and_then(|line| line.split_once('\t'))
        else {
            continue;
        };
        if name == "HEAD" {
            if let Some(branch) = value.strip_prefix("ref: refs/heads/") {
                found.default = Some(branch.to_owned());
            }
        } else if let Some(branch) = name.strip_prefix("refs/heads/")
            && advertised(name)
            && valid_sha(value)
        {
            found.tips.push((branch.to_owned(), value.to_owned()));
        }
    }
    Ok(found)
}

/// About a hundred thousand branches.
const MAX_BRANCH_BYTES: usize = 8 << 20;

/// The files that differ between `base` and `commit`, which `file_at` or `file_at_merge` left in `work`: both names of a
/// moved one, and in no particular order. Without a `base`, against the first parent, which for a merge GitHub made is the
/// tip of the branch it goes into. More than `max_files` is an error, and so is a name that is not UTF-8.
pub fn changed_files(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    base: Option<&str>,
    commit: &str,
    max_files: usize,
    timeout: Duration,
) -> Result<Vec<String>> {
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    let deadline = Instant::now() + timeout;
    let base = match base {
        Some(base) => base.to_owned(),
        None => first_parent(work, commit, deadline)?,
    };
    if !valid_sha(&base) || !valid_sha(commit) {
        return Err(Error::Preparation(
            "revision is not a full object id".into(),
        ));
    }
    if base == commit {
        return Ok(Vec::new());
    }
    if !object_present(work, &base, deadline) {
        let private = access.map(|a| Private::install(work, a)).transpose()?;
        fetch_with(
            work,
            remote,
            PARTIAL_REMOTE,
            &[&base],
            private.as_ref(),
            None,
            None,
            &["--depth", "1", "--filter=blob:none"],
            deadline,
        )?;
    }
    let mut diff = git(work);
    // Names come from the trees alone, so no file has to be fetched for them.
    diff.env("GIT_NO_LAZY_FETCH", "1");
    diff.args(["diff-tree", "-r", "-z", "--name-only", "--no-renames"]);
    diff.args([base.as_str(), commit, "--"]);
    let output = run_capped(
        diff,
        deadline,
        "git diff-tree",
        Some(max_files.saturating_mul(256)),
    )?;
    if !output.success() {
        return Err(Error::Preparation("git diff-tree failed".into()));
    }
    let mut files = Vec::new();
    for name in output.stdout.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        if files.len() == max_files {
            return Err(Error::TooLarge("the list of changed files"));
        }
        let name = std::str::from_utf8(name)
            .map_err(|_| Error::Preparation("a file name is not UTF-8".into()))?;
        files.push(name.to_owned());
    }
    Ok(files)
}

/// Read from the commit itself: a shallow fetch hides parents from every other command.
fn first_parent(work: &Path, commit: &str, deadline: Instant) -> Result<String> {
    if !valid_sha(commit) {
        return Err(Error::Preparation(
            "revision is not a full object id".into(),
        ));
    }
    let mut object = git(work);
    object.args(["cat-file", "commit", commit]);
    let output = run_capped(object, deadline, "git cat-file", Some(64 * 1024))?;
    if !output.success() {
        return Err(Error::Preparation("git cat-file failed".into()));
    }
    output
        .stdout
        .split(|&b| b == b'\n')
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(b"parent "))
        .map(|sha| String::from_utf8_lossy(sha).into_owned())
        .ok_or(Error::Missing)
}

/// The names of a root directory; one with more than this is no source tree.
const MAX_ROOT_BYTES: usize = 1 << 20;

/// What `ls-remote --symref HEAD` prints: `ref: refs/heads/main TAB HEAD` and `<oid> TAB HEAD`. The first line is missing
/// when HEAD names no branch.
fn parse_head(text: &str) -> Option<(Option<String>, String)> {
    let mut branch = None;
    for line in text.lines() {
        let Some((value, "HEAD")) = line.split_once('\t') else {
            continue;
        };
        if let Some(name) = value.strip_prefix("ref: refs/heads/") {
            branch = Some(name.to_owned());
        } else if valid_sha(value) {
            return Some((branch, value.to_owned()));
        }
    }
    None
}

const PARTIAL_REMOTE: &str = "origin";

/// Where the scratch repository keeps the tip of a pull request's base branch.
const BASE_TIP: &str = "refs/sentinel/base";

/// A repository to fetch from `remote` into and throw away, laid out here because `git init` and one
/// `git config` per key cost more processes than the fetch that follows.
fn scratch(work: &Path, remote: &str) -> Result<()> {
    if remote.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    if remote.contains(char::is_control) {
        return Err(Error::Preparation(
            "repository holds a control character".into(),
        ));
    }
    let url = given(remote).replace('\\', r"\\").replace('"', r#"\""#);
    let dir = work.join(".git");
    for name in ["objects", "refs"] {
        fs::create_dir_all(dir.join(name))?;
    }
    fs::write(dir.join("HEAD"), "ref: refs/heads/main\n")?;
    fs::write(
        dir.join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 1\n\tbare = false\n\
             [extensions]\n\tpartialclone = {PARTIAL_REMOTE}\n\
             [remote \"{PARTIAL_REMOTE}\"]\n\turl = \"{url}\"\n\tpromisor = true\n\
             \tpartialclonefilter = blob:none\n"
        ),
    )?;
    Ok(())
}

fn path_blob(
    work: &Path,
    commit: &str,
    path: &str,
    deadline: Instant,
    secrets: &[String],
) -> Result<Option<String>> {
    let mut tree = git(work);
    tree.args(["ls-tree", "-z", commit, "--", path]);
    let output = step(tree, deadline, "git ls-tree", secrets)?;
    // `<mode> SP <type> SP <oid> TAB <path> NUL`
    let entry = String::from_utf8_lossy(&output.stdout);
    let mut fields = entry
        .split('\t')
        .next()
        .unwrap_or_default()
        .split_ascii_whitespace();
    Ok(match (fields.next(), fields.next(), fields.next()) {
        (Some(_), Some("blob"), Some(oid)) if valid_sha(oid) => Some(oid.to_owned()),
        _ => None,
    })
}

fn object_present(work: &Path, oid: &str, deadline: Instant) -> bool {
    let mut exists = git(work);
    // GIT_NO_LAZY_FETCH: a partial clone would otherwise fetch the missing object just to answer.
    exists.env("GIT_NO_LAZY_FETCH", "1");
    exists.args(["cat-file", "-e", oid]);
    step(exists, deadline, "git cat-file", &[]).is_ok()
}

pub fn file_at_merge(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    merge: Merge<'_>,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<FetchedFile> {
    let Merge {
        r#ref: merge_ref,
        head,
        base,
    } = merge;
    if !valid_ref_name(merge_ref)
        || !valid_sha(head)
        || base.is_some_and(|base| !valid_ref(base.r#ref) || !valid_sha(base.sha))
    {
        return Err(Error::Preparation("merge revision is not usable".into()));
    }
    if !valid_path(path) {
        return Err(Error::Preparation(
            "path is not a safe relative path".into(),
        ));
    }
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    let deadline = Instant::now() + timeout;
    scratch(work, remote)?;
    let private = access.map(|a| Private::install(work, a)).transpose()?;
    let secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
    // `FETCH_HEAD` names what was asked for first.
    let tip = base.map(|base| format!("+{}:{BASE_TIP}", base.r#ref));
    let wants: Vec<&str> = iter::once(merge_ref).chain(tip.as_deref()).collect();
    // Blob-less like `file_at`; a failed partial step re-fetches the ref whole and re-checks its head.
    let mut partial = true;
    let commit = loop {
        let fetched = if partial {
            fetch_with(
                work,
                remote,
                PARTIAL_REMOTE,
                &wants,
                private.as_ref(),
                None,
                None,
                &["--depth", "1", "--filter=blob:none"],
                deadline,
            )
        } else {
            fetch(
                work,
                remote,
                &wants,
                private.as_ref(),
                None,
                None,
                SHALLOW,
                deadline,
            )
        };
        match fetched {
            Ok(()) => {}
            Err(Error::Remote {
                cause: Cause::RefMissing,
                ..
            }) => return Err(Error::Merge),
            Err(error @ Error::FetchLimit(_)) => return Err(error),
            Err(_) if partial => {
                partial = false;
                continue;
            }
            Err(error) => return Err(error),
        }
        let commit = fetch_head(work, deadline, &secrets)?;

        // A merge computed for an earlier head or another base would test the wrong change.
        let mut object = git(work);
        object.args(["cat-file", "-p", &commit]);
        let output = run_capped(object, deadline, "git cat-file", Some(64 * 1024))?;
        if !output.success() {
            return Err(Error::Preparation("git cat-file failed".into()));
        }
        let parents: Vec<&[u8]> = output
            .stdout
            .split(|&b| b == b'\n')
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.strip_prefix(b"parent "))
            .collect();
        if !parents.contains(&head.as_bytes()) {
            return Err(Error::Merge);
        }
        // Only a tip will do: with stacked pull requests the old base contains the new one.
        if let Some(base) = base
            && parents.first() != Some(&base.sha.as_bytes())
            && parents.first() != Some(&commit_of(work, BASE_TIP, deadline, &secrets)?.as_bytes())
        {
            return Err(Error::Merge);
        }

        if partial
            && let Some(blob) = path_blob(work, &commit, path, deadline, &secrets)?
            && !object_present(work, &blob, deadline)
            && !left_out(fetch_with(
                work,
                remote,
                PARTIAL_REMOTE,
                &[&blob],
                private.as_ref(),
                None,
                None,
                &["--filter=blob:none"],
                deadline,
            ))?
        {
            partial = false;
            continue;
        }
        break commit;
    };
    drop(private);
    let bytes = read_path(work, &commit, path, max_bytes, deadline, &secrets)?;
    Ok(FetchedFile { commit, bytes })
}

/// `false` means not proven, not absent: a vanished tip answers `false`, an unreachable remote errors.
pub fn is_ancestor(
    work: &Path,
    remote: &str,
    access: Option<&Access>,
    ancestor: &str,
    tip: &str,
    depth: u32,
    timeout: Duration,
) -> Result<bool> {
    if !valid_sha(ancestor) || !valid_sha(tip) || depth == 0 {
        return Err(Error::Preparation("ancestry request is not usable".into()));
    }
    if remote.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    if ancestor == tip {
        return Ok(true);
    }
    let deadline = Instant::now() + timeout;
    scratch(work, remote)?;
    let private = access.map(|a| Private::install(work, a)).transpose()?;
    let fetched = fetch_with(
        work,
        remote,
        PARTIAL_REMOTE,
        &[tip],
        private.as_ref(),
        None,
        None,
        &["--filter=tree:0", "--depth", &depth.to_string()],
        deadline,
    );
    drop(private);
    match fetched {
        Err(Error::Remote {
            cause: Cause::RefMissing | Cause::ObjectMissing | Cause::Unadvertised,
            ..
        }) => return Ok(false),
        fetched => fetched?,
    }
    let limit = (depth as usize).saturating_mul(8).min(1 << 16);
    let mut walk = git(work);
    walk.env("GIT_NO_LAZY_FETCH", "1").args([
        "rev-list",
        &format!("--max-count={limit}"),
        tip,
        "--",
    ]);
    let output = run_capped(walk, deadline, "git rev-list", Some(limit * 66))?;
    if !output.success() {
        return Err(Error::Preparation("git rev-list failed".into()));
    }
    Ok(output
        .stdout
        .split(|&b| b == b'\n')
        .any(|line| line == ancestor.as_bytes()))
}

pub fn ls_remote(
    dir: &Path,
    remote: &str,
    access: Option<&Access>,
    max_refs: usize,
    timeout: Duration,
) -> Result<Vec<crate::RefTip>> {
    Ok(ls_remote_asking(dir, remote, access, max_refs, None, timeout)?.0)
}

/// One ref's tip, and which branch HEAD is: a remote is sent names to look for, so one more costs no
/// round trip. Git lists the peeled commit of an annotated tag only when it is asked for by name,
/// and matches each name against the tail of a ref, so both are asked for and only exact ones kept.
pub fn ls_remote_ref(
    dir: &Path,
    remote: &str,
    access: Option<&Access>,
    ref_name: &str,
    timeout: Duration,
) -> Result<crate::Asked> {
    if !advertised(ref_name) || ref_name.contains(['*', '?', '[', '\\', ',']) {
        return Err(Error::Preparation("ref name looks like an option".into()));
    }
    let (tips, default) = ls_remote_asking(
        dir,
        remote,
        access,
        MAX_TAIL_MATCHES,
        Some(ref_name),
        timeout,
    )?;
    Ok(crate::Asked {
        tip: tips.into_iter().next(),
        default,
    })
}

/// Refs of one repository that end in another ref's whole name; none do unless someone made them.
const MAX_TAIL_MATCHES: usize = 64;

fn ls_remote_asking(
    dir: &Path,
    remote: &str,
    access: Option<&Access>,
    max_refs: usize,
    ref_name: Option<&str>,
    timeout: Duration,
) -> Result<(Vec<crate::RefTip>, Option<String>)> {
    if remote.starts_with('-') {
        return Err(Error::Preparation("repository looks like an option".into()));
    }
    if let Some(access) = access
        && (!access.validate(UnixMillis::now().0) || access.binding.remote != remote)
    {
        return Err(Error::Preparation("source access refused".into()));
    }
    fs::create_dir_all(dir)?;
    let deadline = Instant::now() + timeout;
    let private = access.map(|a| Private::install(dir, a)).transpose()?;
    let secrets = private.as_ref().map(|p| p.secrets()).unwrap_or_default();
    let mut cmd = git(dir);
    transport(&mut cmd, remote, None, private.as_ref());
    match ref_name {
        Some(ref_name) => cmd.args([
            "ls-remote",
            "--symref",
            "--",
            given(remote),
            "HEAD",
            ref_name,
            &format!("{ref_name}^{{}}"),
        ]),
        None => cmd.args(["ls-remote", "--heads", "--tags", "--", given(remote)]),
    };
    let cap = max_refs.min(65_536).saturating_mul(1_200);
    let output = run_capped(cmd, deadline, "git ls-remote", Some(cap))?;
    drop(private);
    if !output.success() {
        return Err(remote_failure(&output, "git ls-remote", &secrets));
    }
    let head = ref_name.and_then(|_| parse_head(&String::from_utf8_lossy(&output.stdout)));
    let tips = parse_tips(&output.stdout, max_refs, ref_name)?;
    Ok((tips, head.and_then(|(branch, _)| branch)))
}

fn parse_tips(out: &[u8], max_refs: usize, only: Option<&str>) -> Result<Vec<crate::RefTip>> {
    let mut tips: Vec<crate::RefTip> = Vec::new();
    let mut peeled: Vec<crate::RefTip> = Vec::new();
    for line in out.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Ok(line) = std::str::from_utf8(line) else {
            return Err(Error::Preparation("unexpected ls-remote output".into()));
        };
        let Some((oid, name)) = line.split_once('\t') else {
            return Err(Error::Preparation("unexpected ls-remote output".into()));
        };
        // Asked for one ref, Git also says what each symbolic one it lists points at.
        if only.is_some() && oid.starts_with("ref: ") {
            continue;
        }
        if !valid_sha(oid) {
            return Err(Error::Preparation("unexpected ls-remote output".into()));
        }
        if only.is_some_and(|only| name.strip_suffix("^{}").unwrap_or(name) != only) {
            continue;
        }
        let tip = if let Some(base) = name.strip_suffix("^{}") {
            crate::RefTip {
                name: base.to_owned(),
                oid: oid.to_owned(),
                peeled: Some(oid.to_owned()),
            }
        } else {
            crate::RefTip {
                name: name.to_owned(),
                oid: oid.to_owned(),
                peeled: None,
            }
        };
        if !advertised(&tip.name) {
            return Err(Error::Preparation("unexpected ls-remote output".into()));
        }
        if tip.peeled.is_some() {
            peeled.push(tip);
        } else {
            tips.push(tip);
        }
    }
    if tips.len() > max_refs {
        return Err(Error::TooLarge("git ls-remote"));
    }
    for peel in peeled {
        if let Some(tip) = tips.iter_mut().find(|t| t.name == peel.name) {
            tip.peeled = peel.peeled;
        }
    }
    Ok(tips)
}

fn advertised(name: &str) -> bool {
    name.starts_with("refs/")
        && name.len() <= 1024
        && !name.contains("..")
        && !name.bytes().any(|b| !(0x21..=0x7e).contains(&b))
}

pub(crate) struct Private {
    dir: PathBuf,
    ssh: bool,
    ca: bool,
    username: Option<String>,
    secret: Option<String>,
}

impl Private {
    pub(crate) fn install(work: &Path, access: &Access) -> Result<Self> {
        let dir = work.with_extension("askpass");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut private = Self {
            dir,
            ssh: false,
            ca: false,
            username: None,
            secret: None,
        };
        if !access.binding.trust.is_empty() {
            private.write("trust", access.binding.trust.as_bytes(), 0o600)?;
            private.ca = true;
        }
        match &access.credential {
            SourceCredential::Public => {}
            SourceCredential::Https { username, secret } => {
                private.username = Some(username.clone());
                private.secret = Some(secret.clone());
            }
            SourceCredential::Ssh { private_key } => {
                private.ssh = true;
                private.write("key", private_key.as_bytes(), 0o600)?;
                let file = |name| private.dir.join(name).to_string_lossy().into_owned();
                let config =
                    remote::ssh_config(&access.binding.remote, &file("key"), &file("trust"))
                        .ok_or_else(|| Error::Preparation("source access refused".into()))?;
                private.write("ssh_config", config.as_bytes(), 0o600)?;
                private.write("connect", remote::CONNECT, 0o700)?;
            }
        }
        Ok(private)
    }

    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(self.dir.join(name))?
            .write_all(bytes)?;
        Ok(())
    }

    pub(crate) fn secrets(&self) -> Vec<String> {
        self.secret.iter().cloned().collect()
    }

    pub(crate) fn configure(&self, cmd: &mut Command) {
        cmd.args([
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.sslVerify=true",
            "-c",
            "credential.helper=",
            "-c",
            "protocol.allow=never",
            "-c",
            if self.ssh {
                "protocol.ssh.allow=always"
            } else {
                "protocol.https.allow=always"
            },
        ]);
        if self.ssh {
            cmd.env("SENTINEL_GIT_CONNECT", self.dir.join("connect"))
                .env("SENTINEL_GIT_SSH", self.dir.join("ssh_config"));
        } else {
            if self.ca {
                cmd.env("GIT_SSL_CAINFO", self.dir.join("trust"));
            }
            if let (Some(username), Some(secret)) = (&self.username, &self.secret) {
                remote::authenticate(cmd, username, secret);
            }
        }
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::cause;
    use crate::Cause;

    #[test]
    fn a_committed_gitconfig_cannot_configure_git() {
        let work = tempfile::tempdir().unwrap();
        std::fs::write(
            work.path().join(".gitconfig"),
            "[user]\n\tname = planted\n[core]\n\tfsmonitor = false\n",
        )
        .unwrap();
        let cmd = super::git(work.path());
        let home = cmd
            .get_envs()
            .find(|(k, _)| *k == "HOME")
            .and_then(|(_, v)| v)
            .unwrap()
            .to_owned();
        assert!(!std::path::Path::new(&home).exists());
        assert!(!std::path::Path::new(&home).starts_with(work.path()));
        let mut read = super::git(work.path());
        read.args(["config", "--global", "--list"]);
        let out = super::run(
            read,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
            "git config",
        )
        .unwrap();
        assert!(!String::from_utf8_lossy(&out.stdout).contains("planted"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_childs_exit_wakes_a_parked_wait() {
        use std::{
            process::Command,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            thread,
            time::{Duration, Instant},
        };
        let mut child = Command::new("sleep").arg("600").spawn().unwrap();
        let watch = super::ExitWatch::of(&child);
        assert!(watch.wakes_on_exit(), "this kernel has pidfds");
        let woke = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&woke);
        let parked = thread::spawn(move || {
            watch.park(Duration::from_secs(60));
            flag.store(true, Ordering::Release);
        });
        thread::sleep(Duration::from_millis(200));
        assert!(
            !woke.load(Ordering::Acquire),
            "the wait returned while the child was alive"
        );
        let killed = Instant::now();
        child.kill().unwrap();
        parked.join().unwrap();
        assert!(woke.load(Ordering::Acquire));
        assert!(
            killed.elapsed() < Duration::from_secs(30),
            "held to the park bound"
        );
        child.wait().unwrap();
    }

    fn sh(script: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    fn soon() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(30)
    }

    #[test]
    fn a_machine_without_git_is_told_so() {
        let refused = |command| {
            super::run(command, soon(), "probe")
                .unwrap_err()
                .to_string()
        };
        let absent = refused(std::process::Command::new("no-such-git"));
        assert_eq!(absent, "git: this machine has no `no-such-git` program");
        let mut elsewhere = sh("true");
        elsewhere.current_dir("/nonexistent");
        assert!(refused(elsewhere).starts_with("io: "));
    }

    #[test]
    fn a_child_that_exits_after_overflowing_the_cap_is_too_large() {
        // 40 000 bytes fit the pipe buffer, so the child exits 0 before the
        // reader has stopped; the truncated read must still be refused.
        for _ in 0..50 {
            let result = super::run_capped(
                sh("head -c 40000 /dev/zero"),
                soon(),
                "capped",
                Some(16_384),
            );
            assert_matches!(result, Err(crate::Error::TooLarge("capped")));
        }
    }

    #[test]
    fn output_exactly_at_the_cap_is_kept_whole() {
        let out = super::run_capped(
            sh("head -c 16384 /dev/zero"),
            soon(),
            "capped",
            Some(16_384),
        )
        .unwrap();
        assert_eq!(out.stdout.len(), 16_384);
    }

    fn failure_text(script: &str, secret: &str) -> String {
        let err = super::step(sh(script), soon(), "git probe", &[secret.to_owned()])
            .expect_err("the command fails");
        err.to_string()
    }

    #[test]
    fn a_lookup_that_ran_out_of_time_is_not_a_missing_file() {
        use std::os::unix::ffi::OsStrExt;
        let work = tempfile::tempdir().unwrap();
        super::init(work.path(), soon()).unwrap();
        let read = |commit: &str, deadline| {
            super::read_path(work.path(), commit, "ci.yml", 1024, deadline, &[])
        };
        let absent = read(&"a".repeat(40), soon());
        assert_matches!(absent, Err(crate::Error::Missing));

        // Git waits for good to open an object that is a pipe nobody writes to.
        let dir = work.path().join(".git/objects/bb");
        std::fs::create_dir(&dir).unwrap();
        let pipe = std::ffi::CString::new(dir.join("b".repeat(38)).as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        let expired = read(&"b".repeat(40), deadline);
        assert_matches!(expired, Err(crate::Error::Timeout(_)));
    }

    #[test]
    fn a_secret_straddling_the_excerpt_cut_is_redacted_whole() {
        let text = failure_text(
            "{ printf '%190s' '' | tr ' ' x; echo SECRETTOKEN123; } >&2; exit 1",
            "SECRETTOKEN123",
        );
        assert!(!text.contains("SECR"), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
    }

    #[test]
    fn a_secret_holding_a_control_character_is_redacted() {
        let text = failure_text(
            "printf 'denied SECRET\\tTOKEN123\\n' >&2; exit 1",
            "SECRET\tTOKEN123",
        );
        assert!(!text.contains("SECR"), "{text}");
        assert!(text.contains("denied [redacted]"), "{text}");
    }

    #[test]
    fn a_remotes_failure_is_told_apart_by_what_git_printed() {
        for (stderr, expected) in [
            (
                "fatal: couldn't find remote ref refs/pull/7/merge",
                Cause::RefMissing,
            ),
            (
                "fatal: remote error: upload-pack: not our ref 0123\nfatal: the remote end hung up unexpectedly",
                Cause::ObjectMissing,
            ),
            (
                "error: Server does not allow request for unadvertised object 0123",
                Cause::Unadvertised,
            ),
            (
                "remote: Repository not found.\nfatal: repository 'https://github.com/o/r.git/' not found",
                Cause::Auth,
            ),
            (
                "fatal: Authentication failed for 'https://github.com/o/r.git/'",
                Cause::Auth,
            ),
            (
                "fatal: unable to access 'https://github.com/o/r.git/': The requested URL returned error: 403",
                Cause::Auth,
            ),
            (
                "fatal: unable to access 'https://github.com/o/r.git/': Could not resolve host: github.com",
                Cause::Network,
            ),
            (
                "fatal: unable to access 'https://github.com/o/r.git/': The requested URL returned error: 503",
                Cause::Network,
            ),
            ("fatal: transport 'ssh' not allowed", Cause::Other),
        ] {
            assert_eq!(cause(stderr), expected, "{stderr}");
        }
    }
}
