//! The programs of the steps: whose they are, how they start, and how all of them end.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    io,
    mem::DropGuard,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_protocol::{
    agent::{Exec, Reply, SYSTEM, Stream},
    step_summary,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BAD_LENGTH, ERROR_NO_MORE_FILES, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    },
    Security::{
        EqualSid, GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        IO::{CreateIoCompletionPort, GetQueuedCompletionStatus},
        JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT},
        RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
        SystemServices::JOB_OBJECT_MSG_JOB_MEMORY_LIMIT,
        Threading::{
            CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
            GetProcessTimes, INFINITE, InitializeProcThreadAttributeList, OpenProcess,
            OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
            STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
            WaitForSingleObject,
        },
    },
};

use super::place;
use crate::{
    pump::{self, Pump},
    stream::{Writer, send},
};

/// A desktop that started nothing and ended nothing for this long is complete; one that never rests is taken as it is.
const RESTED: Duration = Duration::from_secs(2);
const DESKTOP_START: Duration = Duration::from_secs(30);
/// How long ended processes may take to be gone.
const GONE: Duration = Duration::from_secs(10);
/// What an ended process leaves as its exit code.
const KILLED: u32 = 137;
/// Bytes a step's output pipe holds.
const PIPE_BYTES: u32 = 64 << 10;

/// Whose rights the steps have.
pub(super) enum User {
    /// Who is signed in at the machine's screen.
    Session,
    /// Who runs the agent: only the system account may ask for somebody else.
    #[cfg(test)]
    Caller,
}

impl User {
    fn token(&self) -> io::Result<Option<OwnedHandle>> {
        match self {
            User::Session => {
                let mut token = null_mut();
                // SAFETY: `token` is a writable place for the handle.
                let ok = unsafe { WTSQueryUserToken(WTSGetActiveConsoleSessionId(), &mut token) };
                done(ok)?;
                // SAFETY: a fresh handle that nothing else owns.
                Ok(Some(unsafe { OwnedHandle::from_raw_handle(token) }))
            }
            #[cfg(test)]
            User::Caller => Ok(None),
        }
    }
}

/// A process, and when it started: its number is given to another one once it is gone.
type Process = (u32, u64);

pub(super) struct Steps {
    user: User,
    job: OwnedHandle,
    /// The user's processes that were there before the first step: the desktop.
    desktop: Mutex<Option<HashSet<Process>>>,
    /// Whether the desktop was waited for.
    complete: Mutex<bool>,
    running: Mutex<usize>,
    idle: Condvar,
    out_of_memory: Arc<AtomicU64>,
}

fn done(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: every caller hands over a fresh handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

impl Steps {
    pub(super) fn new(user: User) -> io::Result<Steps> {
        // SAFETY: neither object needs a name or attributes.
        let (job, port) = unsafe {
            (
                owned(CreateJobObjectW(null(), null()))?,
                owned(CreateIoCompletionPort(
                    INVALID_HANDLE_VALUE,
                    null_mut(),
                    0,
                    1,
                ))?,
            )
        };
        let told = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: null_mut(),
            CompletionPort: port.as_raw_handle(),
        };
        // SAFETY: `told` is what this class takes, of the size given.
        done(unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectAssociateCompletionPortInformation,
                (&raw const told).cast(),
                size_of_val(&told) as u32,
            )
        })?;
        let out_of_memory = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&out_of_memory);
        thread::spawn(move || {
            loop {
                let (mut message, mut key, mut detail) = (0, 0, null_mut());
                // SAFETY: the port is open and all three places are writable.
                let ok = unsafe {
                    GetQueuedCompletionStatus(
                        port.as_raw_handle(),
                        &mut message,
                        &mut key,
                        &mut detail,
                        INFINITE,
                    )
                };
                if ok == 0 {
                    return;
                }
                if message == JOB_OBJECT_MSG_JOB_MEMORY_LIMIT {
                    count.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let steps = Steps {
            user,
            job,
            desktop: Mutex::new(None),
            complete: Mutex::new(false),
            running: Mutex::new(0),
            idle: Condvar::new(),
            out_of_memory,
        };
        steps.limit(None)?;
        Ok(steps)
    }

    /// Waits until the steps' user is signed in and the desktop is there: what it starts after the first step began would
    /// be ended as something the step left.
    pub(super) fn wait_for_user(&self, limit: Duration) -> io::Result<()> {
        let deadline = Instant::now() + limit;
        let token = loop {
            match self.user.token() {
                Ok(token) => break token,
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        };
        let mut complete = self.complete.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(token) = &token
            && !*complete
        {
            wait_until_same(RESTED, DESKTOP_START, || {
                let there = processes_of(token)?.into_iter().map(|(p, _)| p);
                Ok(there.collect::<HashSet<_>>())
            })?;
        }
        *complete = true;
        Ok(())
    }

    /// Does `what` with the rights of the steps' user.
    pub(super) fn as_user<T>(&self, what: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let Some(token) = self.user.token()? else {
            return what();
        };
        // SAFETY: `token` is a user's token.
        done(unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) })?;
        let _back = DropGuard::new((), |()| {
            // SAFETY: a plain call. A thread that cannot come back must not go on.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        });
        what()
    }

    fn limit(&self, memory: Option<usize>) -> io::Result<()> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(bytes) = memory {
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            limits.JobMemoryLimit = bytes;
        }
        // SAFETY: `limits` is what this class takes, of the size given.
        done(unsafe {
            SetInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            )
        })
    }

    pub(super) fn limit_memory(&self, bytes: u64) -> io::Result<()> {
        self.limit(Some(usize::try_from(bytes).map_err(io::Error::other)?))
    }

    /// How often a program was refused memory because all of them had reached the limit.
    pub(super) fn out_of_memory(&self) -> u64 {
        self.out_of_memory.load(Ordering::SeqCst)
    }

    pub(super) fn wait_idle(&self, limit: Duration) -> bool {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let (running, _) = self
            .idle
            .wait_timeout_while(running, limit, |running| *running > 0)
            .unwrap_or_else(PoisonError::into_inner);
        *running == 0
    }

    /// Ends everything the steps started and waits until it is gone: what is in the job object, and what got out of it
    /// by asking another program for its start, as the task scheduler or WMI.
    pub(super) fn end_all(&self) -> io::Result<()> {
        // SAFETY: `job` is open.
        done(unsafe { TerminateJobObject(self.job.as_raw_handle(), KILLED) })?;
        let deadline = Instant::now() + GONE;
        loop {
            let strays = self.end_strays()?;
            if strays == 0 && self.in_job()? == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("a process would not end"));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn in_job(&self) -> io::Result<u32> {
        let mut counts = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: `counts` is what this class fills, of the size given.
        done(unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut counts).cast(),
                size_of_val(&counts) as u32,
                null_mut(),
            )
        })?;
        Ok(counts.ActiveProcesses)
    }

    /// Ends the user's processes that are not the desktop's, and says how many there were.
    fn end_strays(&self) -> io::Result<usize> {
        let desktop = self.desktop.lock().unwrap_or_else(PoisonError::into_inner);
        // Before the first step there is nothing to end.
        let (Some(desktop), Some(token)) = (&*desktop, self.user.token()?) else {
            return Ok(0);
        };
        let mut found = 0;
        for (process, handle) in processes_of(&token)? {
            if desktop.contains(&process) {
                continue;
            }
            found += 1;
            // SAFETY: `handle` was opened for this. One that is ending already refuses.
            unsafe { TerminateProcess(handle.as_raw_handle(), KILLED) };
        }
        Ok(found)
    }

    pub(super) fn start(
        self: &Arc<Self>,
        exec: &Exec,
        root: &Path,
        writer: &Writer,
    ) -> io::Result<()> {
        let token = match &*exec.user {
            "" => self.user.token()?,
            SYSTEM => None,
            _ => {
                return Err(io::Error::other(
                    "a step on Windows runs as the user of the machine and as no other",
                ));
            }
        };
        let (program, arguments) = exec
            .argv
            .split_first()
            .ok_or_else(|| io::Error::other("empty argv"))?;
        let workdir = place(root, &format!("{}{}", exec.root, exec.workdir))?;
        if let Some(token) = &token {
            let mut desktop = self.desktop.lock().unwrap_or_else(PoisonError::into_inner);
            if desktop.is_none() {
                *desktop = Some(processes_of(token)?.into_iter().map(|(p, _)| p).collect());
            }
        }
        let mut environment = Environment::of(token.as_ref(), &exec.env)?;
        if let Some(path) = exec.tools.onto(environment.get("PATH")) {
            environment.set("PATH".into(), path);
        }
        // Every step writes files of its own here.
        let own = place(root, &format!("{}{}", exec.root, step_summary::MOUNT))?;
        let program = self.as_user(|| {
            if exec.user != SYSTEM {
                std::fs::create_dir_all(&own)?;
            }
            find(program, &workdir, environment.get("PATH"))
        })?;
        let (out, out_end) = output_pipe()?;
        let (err, err_end) = output_pipe()?;
        let process = spawn(
            token.as_ref(),
            &self.job,
            &program,
            &command_line(&program, arguments)?,
            &environment.block()?,
            &workdir,
            [&nothing()?, &out_end, &err_end],
        )
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("{} in {}: {e}", program.display(), exec.workdir),
            )
        })?;
        // The pipes end with the step only when nobody here holds them too.
        drop((out_end, err_end));
        *self.running.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        let (eof_tx, eof) = mpsc::channel();
        let pumps = [(out, Stream::Stdout), (err, Stream::Stderr)].map(|(pipe, stream)| {
            Pump::start(pipe, Arc::clone(writer), exec.id, stream, eof_tx.clone())
        });
        let (steps, writer, id) = (Arc::clone(self), Arc::clone(writer), exec.id);
        thread::spawn(move || {
            let code = exit_code(&process);
            pump::drain(&pumps, &eof);
            *steps.running.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
            steps.idle.notify_all();
            let _ = send(
                &writer,
                &Reply::Exited {
                    id,
                    code,
                    signal: None,
                },
            );
        });
        Ok(())
    }
}

/// Asks `now` until it answered the same, and not nothing, for as long as `rested`, or until `limit` is over.
pub(super) fn wait_until_same(
    rested: Duration,
    limit: Duration,
    mut now: impl FnMut() -> io::Result<HashSet<Process>>,
) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    let (mut last, mut since) = (now()?, Instant::now());
    while (last.is_empty() || since.elapsed() < rested) && Instant::now() < deadline {
        thread::sleep(rested / 20);
        let there = now()?;
        if there != last {
            (last, since) = (there, Instant::now());
        }
    }
    Ok(())
}

/// Waits for the end of a process. Without its code nobody knows how it ended, and that is no success.
fn exit_code(process: &OwnedHandle) -> Option<i32> {
    let mut code = 0;
    // SAFETY: `process` is open and `code` is writable.
    let known = unsafe {
        WaitForSingleObject(process.as_raw_handle(), INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(process.as_raw_handle(), &mut code) != 0
    };
    known.then_some(code.cast_signed())
}

/// The processes with the user of `token`, opened to be ended.
fn processes_of(token: &OwnedHandle) -> io::Result<Vec<(Process, OwnedHandle)>> {
    let user = user_of(token)?;
    // SAFETY: a plain call.
    let list = loop {
        match owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) {
            // The system asks for another try.
            Err(e) if e.raw_os_error() == Some(ERROR_BAD_LENGTH as i32) => {}
            list => break list?,
        }
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = Vec::new();
    // SAFETY: `list` is open and `entry` says its size.
    let mut more = unsafe { Process32FirstW(list.as_raw_handle(), &mut entry) };
    while more != 0 {
        let pid = entry.th32ProcessID;
        // One that is gone by now, or that is the system's own, cannot be opened.
        // SAFETY: plain calls; every place is writable and every handle open.
        unsafe {
            let mut its_token = null_mut();
            if let Ok(process) = owned(OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                0,
                pid,
            )) && OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut its_token) != 0
                && let Ok(its_token) = owned(its_token)
                && let Ok(its_user) = user_of(&its_token)
                && EqualSid(sid(&user), sid(&its_user)) != 0
            {
                let mut times = [FILETIME::default(); 4];
                let [started, exited, kernel, spent] = &mut times;
                done(GetProcessTimes(
                    process.as_raw_handle(),
                    started,
                    exited,
                    kernel,
                    spent,
                ))?;
                let since =
                    u64::from(started.dwHighDateTime) << 32 | u64::from(started.dwLowDateTime);
                // An ended one stays for as long as somebody has it open.
                if WaitForSingleObject(process.as_raw_handle(), 0) != WAIT_OBJECT_0 {
                    found.push(((pid, since), process));
                }
            }
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(list.as_raw_handle(), &mut entry) };
    }
    let end = io::Error::last_os_error();
    if end.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        return Err(end);
    }
    Ok(found)
}

/// A `TOKEN_USER` and the identifier it points to, aligned as it wants to be.
fn user_of(token: &OwnedHandle) -> io::Result<Vec<u64>> {
    // An identifier has at most 68 bytes.
    let (mut user, mut len) = (vec![0u64; 16], 0);
    // SAFETY: `user` is writable for the size given.
    done(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user[..]) as u32,
            &mut len,
        )
    })?;
    Ok(user)
}

fn sid(user: &[u64]) -> *mut core::ffi::c_void {
    // SAFETY: `user_of` filled it, and what is inside points into the same allocation.
    unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid }
}

/// An output pipe: the agent's end, and the one the step inherits.
fn output_pipe() -> io::Result<(File, OwnedHandle)> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = wide(OsStr::new(&format!(
        r"\\.\pipe\sentinel-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )))?;
    let inherited = inheritable();
    // SAFETY: `name` ends with a zero. The first call fails when the name exists, and the pipe takes one client, so the
    // second call reaches this pipe or none.
    unsafe {
        let ours = owned(CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            PIPE_BYTES,
            0,
            null(),
        ))?;
        let theirs = owned(CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &inherited,
            OPEN_EXISTING,
            0,
            null_mut(),
        ))?;
        Ok((File::from(ours), theirs))
    }
}

/// An empty standard input.
fn nothing() -> io::Result<OwnedHandle> {
    let name = wide(OsStr::new("NUL"))?;
    let inherited = inheritable();
    // SAFETY: `name` ends with a zero.
    owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inherited,
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    })
}

fn inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}

/// Starts a program inside the job object, so that nothing it does happens outside, with these three handles and no other.
fn spawn(
    token: Option<&OwnedHandle>,
    job: &OwnedHandle,
    program: &Path,
    command_line: &[u16],
    environment: &[u16],
    workdir: &Path,
    streams: [&OwnedHandle; 3],
) -> io::Result<OwnedHandle> {
    let program = wide(program.as_os_str())?;
    let workdir = wide(workdir.as_os_str())?;
    let mut desktop = wide(OsStr::new(r"winsta0\default"))?;
    // The call may write into it.
    let mut command_line = command_line.to_vec();
    let (jobs, streams) = (
        [job.as_raw_handle()],
        streams.map(AsRawHandle::as_raw_handle),
    );

    let mut size = 0;
    // SAFETY: this call only tells the size.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) };
    let mut list = vec![0u64; size.div_ceil(8)];
    let list = list.as_mut_ptr().cast();
    // SAFETY: `list` has the size asked for, and `jobs` and `streams` live until it is deleted.
    unsafe { done(InitializeProcThreadAttributeList(list, 2, 0, &mut size))? };
    let list = DropGuard::new(list, |list| {
        // SAFETY: it was initialized.
        unsafe { DeleteProcThreadAttributeList(list) }
    });
    for (attribute, handles) in [
        (PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs[..]),
        (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &streams[..]),
    ] {
        // SAFETY: as above.
        done(unsafe {
            UpdateProcThreadAttribute(
                *list,
                0,
                attribute as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        })?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = streams;
    startup.lpAttributeList = *list;
    let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
    let mut started = PROCESS_INFORMATION::default();
    // SAFETY: every text ends with a zero, the environment with two, and all of it outlives the call.
    unsafe {
        let ok = match token {
            Some(token) => CreateProcessAsUserW(
                token.as_raw_handle(),
                program.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                environment.as_ptr().cast(),
                workdir.as_ptr(),
                &startup.StartupInfo,
                &mut started,
            ),
            None => CreateProcessW(
                program.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                environment.as_ptr().cast(),
                workdir.as_ptr(),
                &startup.StartupInfo,
                &mut started,
            ),
        };
        done(ok)?;
        drop(owned(started.hThread));
        owned(started.hProcess)
    }
}

/// A text as the system takes it. One with a zero inside would be cut there.
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::other("a zero byte in a text"));
    }
    wide.push(0);
    Ok(wide)
}

/// The variables of a step, by their names in capitals: the system does not tell `Path` from `PATH`.
struct Environment(BTreeMap<String, (OsString, OsString)>);

impl Environment {
    /// What the user finds after signing in, and over it what the job says.
    fn of(token: Option<&OwnedHandle>, given: &[(String, String)]) -> io::Result<Self> {
        let mut variables = Environment(BTreeMap::new());
        let mut block = null_mut();
        let token = token.map_or(null_mut(), AsRawHandle::as_raw_handle);
        // SAFETY: `block` is a writable place for the pointer.
        done(unsafe { CreateEnvironmentBlock(&mut block, token, 0) })?;
        let block = DropGuard::new(block, |block| {
            // SAFETY: the call above made it.
            unsafe { DestroyEnvironmentBlock(block) };
        });
        let mut at: *const u16 = block.cast();
        // SAFETY: the block is a row of texts that each end with a zero, and an empty one ends it.
        unsafe {
            while *at != 0 {
                let len = (0..).take_while(|&i| *at.add(i) != 0).count();
                let entry = std::slice::from_raw_parts(at, len);
                at = at.add(len + 1);
                // The first character may be an equals sign: the working directory of a drive.
                if let Some(end) = entry[1..].iter().position(|&c| c == u16::from(b'=')) {
                    variables.set(
                        OsString::from_wide(&entry[..=end]),
                        OsString::from_wide(&entry[end + 2..]),
                    );
                }
            }
        }
        for (name, value) in given {
            if name.is_empty() || name.contains('=') {
                return Err(io::Error::other("a variable without a usable name"));
            }
            variables.set(name.into(), value.into());
        }
        Ok(variables)
    }

    fn set(&mut self, name: OsString, value: OsString) {
        let key = name.to_string_lossy().to_uppercase();
        self.0.insert(key, (name, value));
    }

    fn get(&self, key: &str) -> Option<&OsStr> {
        self.0.get(key).map(|(_, value)| value.as_os_str())
    }

    fn block(&self) -> io::Result<Vec<u16>> {
        let mut block = Vec::new();
        for (name, value) in self.0.values() {
            let mut entry = name.clone();
            entry.push("=");
            entry.push(value);
            block.extend(wide(&entry)?);
        }
        // Even an empty one ends with two.
        block.extend([0, 0]);
        Ok(block)
    }
}

/// The program a step names, looked for as its own shell would, and not where the agent stands. A batch file is none: only
/// its shell knows how to quote its arguments.
fn find(program: &str, workdir: &Path, path: Option<&OsStr>) -> io::Result<PathBuf> {
    let named = Path::new(program);
    let candidates = |at: PathBuf| {
        let mut with = at.clone().into_os_string();
        with.push(".exe");
        [at, with.into()]
    };
    let found = if program.contains(['/', '\\', ':']) {
        candidates(workdir.join(named))
            .into_iter()
            .find(|p| p.is_file())
    } else {
        std::env::split_paths(path.unwrap_or_default())
            .filter(|dir| dir.is_absolute())
            .flat_map(|dir| candidates(dir.join(named)))
            .find(|p| p.is_file())
    };
    let found = found
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{program}: not found")))?;
    let batch = |kind: &OsStr| kind.eq_ignore_ascii_case("bat") || kind.eq_ignore_ascii_case("cmd");
    if found.extension().is_some_and(batch) {
        return Err(io::Error::other(format!(
            "{program}: a batch file needs its shell"
        )));
    }
    Ok(found)
}

/// One text of all arguments, which programs take apart again as the C runtime does.
fn command_line(program: &Path, arguments: &[String]) -> io::Result<Vec<u16>> {
    // A file name holds no quote.
    let mut line = format!("\"{}\"", program.display());
    for argument in arguments {
        line.push(' ');
        if !argument.is_empty() && !argument.contains([' ', '\t', '\n', '\x0b', '"']) {
            line.push_str(argument);
            continue;
        }
        line.push('"');
        let mut slashes = 0;
        for c in argument.chars() {
            // Backslashes count only before a quote: there each needs another, and the quote one more.
            if c == '"' {
                line.extend(std::iter::repeat_n('\\', slashes + 1));
            }
            slashes = if c == '\\' { slashes + 1 } else { 0 };
            line.push(c);
        }
        line.extend(std::iter::repeat_n('\\', slashes));
        line.push('"');
    }
    wide(OsStr::new(&line))
}
