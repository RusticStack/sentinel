//! The way `sentinel admin` reaches a running controller: `admin.sock` in its data directory.
//!
//! A connection carries one command. The caller sends its arguments and its standard input, each as one frame (a length
//! of four bytes, big-endian, and the bytes), the first as a JSON list. The answer is a series of frames with a byte in
//! front: a line for standard output, a line for standard error, or the end with whether it worked.
//!
//! Only root and the account the controller runs as get an answer: the directory is closed to everyone else, and the
//! kernel says who is at the other end.

use std::{
    fs,
    io::{self, Read, Write},
    mem::DropGuard,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use clap::Parser;
use sentinel_store::{Store, objects::Objects};

use super::{Error, Host, Stream, carry_out, fail, takes};
use crate::cli::{Cli, Command};

const SOCKET: &str = "admin.sock";
const MAX_FRAME: usize = 1 << 20;
/// Commands at once. One that finds no room is told so.
const COMMANDS: usize = 4;
/// How long either end waits for the other to send or take a frame.
const PATIENCE: Duration = Duration::from_secs(10);

const OUT: u8 = 1;
const ERR: u8 = 2;
const DONE: u8 = 3;
const FAILED: u8 = 4;

/// The directory held open, and the socket's address through it: an address has room for about a hundred bytes, which a
/// path can exceed.
fn address(data_dir: &Path) -> io::Result<(OwnedFd, PathBuf)> {
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(data_dir)?;
    let path = PathBuf::from(format!("/proc/self/fd/{}/{SOCKET}", dir.as_raw_fd()));
    Ok((dir.into(), path))
}

fn send(to: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    to.write_all(&length.to_be_bytes())?;
    to.write_all(bytes)
}

fn receive(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Has the running controller carry out this process's command. `None` when no controller listens.
pub fn ask(data_dir: &Path, input: &[u8]) -> Option<Result<(), Error>> {
    let (_dir, path) = address(data_dir).ok()?;
    let mut stream = UnixStream::connect(path).ok()?;
    Some(converse(&mut stream, input))
}

fn converse(stream: &mut UnixStream, input: &[u8]) -> Result<(), Error> {
    let lost = |error: io::Error| {
        fail(format!(
            "the controller did not finish the command ({error}); see what it did before you repeat it"
        ))
    };
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| fail("an argument is not valid Unicode"))?;
    let args = serde_json::to_vec(&args).map_err(|error| fail(error.to_string()))?;
    stream.set_write_timeout(Some(PATIENCE)).map_err(lost)?;
    // A controller that takes no more commands says so without reading this one.
    let sent = send(stream, &args).and_then(|()| send(stream, input));
    let mut sent = sent.err();
    loop {
        let mut kind = [0];
        stream
            .read_exact(&mut kind)
            .map_err(|error| lost(sent.take().unwrap_or(error)))?;
        let mut line = receive(stream).map_err(lost)?;
        let text = String::from_utf8_lossy(&line);
        match kind[0] {
            OUT => sentinel::client::stdout_fmt(format_args!("{text}")),
            ERR => eprint!("{text}"),
            DONE => return Ok(()),
            _ => return Err(fail(text.into_owned())),
        }
        sentinel_auth::secret::wipe(&mut line);
    }
}

/// What the commands of a running controller work on.
#[derive(Clone)]
pub struct Live {
    pub data_dir: PathBuf,
    pub store: Arc<Store>,
    pub objects: Arc<Objects>,
    pub apps: sentinel_github::apps::Apps,
    pub on_activate: sentinel_api::OnActivate,
}

/// The controller's end.
pub struct Listener {
    stop: Arc<AtomicBool>,
    data_dir: PathBuf,
    thread: Option<JoinHandle<()>>,
}

impl Listener {
    /// The caller owns the database, so a socket that is there is one a crash left.
    pub fn start(live: Live) -> io::Result<Listener> {
        let (dir, path) = address(&live.data_dir)?;
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        drop(dir);
        let stop = Arc::new(AtomicBool::new(false));
        let data_dir = live.data_dir.clone();
        let stopped = Arc::clone(&stop);
        let thread = sentinel_core::vital::spawn("sentinel-admin", move || {
            serve(&listener, &live, &stopped);
        })?;
        Ok(Listener {
            stop,
            data_dir,
            thread: Some(thread),
        })
    }

    /// Takes no more commands. One that is running finishes by itself, or with the process.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let Ok((_dir, path)) = address(&self.data_dir) else {
            return;
        };
        // Wakes the thread, which waits for a connection.
        let woken = UnixStream::connect(&path).is_ok();
        let _ = fs::remove_file(&path);
        if let Some(thread) = self.thread.take().filter(|_| woken) {
            let _ = thread.join();
        }
    }
}

fn serve(listener: &UnixListener, live: &Live, stop: &AtomicBool) {
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::Acquire) {
            return;
        }
        let mut stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(event = "admin_accept_failed", %error);
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        if !allowed(&stream) || stream.set_write_timeout(Some(PATIENCE)).is_err() {
            continue;
        }
        if busy.fetch_add(1, Ordering::AcqRel) >= COMMANDS {
            busy.fetch_sub(1, Ordering::AcqRel);
            let _ = end(
                &mut stream,
                Err("the controller is busy with other commands; try again"),
            );
            continue;
        }
        let slot = DropGuard::new(Arc::clone(&busy), |busy| {
            busy.fetch_sub(1, Ordering::AcqRel);
        });
        let live = live.clone();
        let _ = std::thread::Builder::new()
            .name("sentinel-admin-command".into())
            .spawn(move || {
                answer(stream, live, slot);
            });
    }
}

/// Whether root or this process's own account is at the other end.
fn allowed(stream: &UnixStream) -> bool {
    let mut peer = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the descriptor is an open socket, and `peer` and `length` are valid for the kernel to write a `ucred` and
    // its size to.
    let (told, own) = unsafe {
        (
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &raw mut length,
            ),
            libc::geteuid(),
        )
    };
    told == 0 && (peer.uid == 0 || peer.uid == own)
}

fn end(stream: &mut UnixStream, outcome: Result<(), &str>) -> io::Result<()> {
    let (kind, text) = match outcome {
        Ok(()) => (DONE, ""),
        Err(text) => (FAILED, text),
    };
    stream.write_all(&[kind])?;
    send(stream, text.as_bytes())
}

/// Gives the caller's place back before the caller learns that it is done, so that its next command finds one free: a
/// parameter is dropped before the ones in front of it.
fn answer(
    mut stream: UnixStream,
    live: Live,
    place: DropGuard<Arc<AtomicUsize>, impl FnOnce(Arc<AtomicUsize>)>,
) {
    let asked = (|| -> io::Result<_> {
        stream.set_read_timeout(Some(PATIENCE))?;
        let args = receive(&mut stream)?;
        let input = receive(&mut stream)?;
        Ok((args, input, Arc::new(Mutex::new(stream.try_clone()?))))
    })();
    let Ok((args, input, lines)) = asked else {
        return;
    };
    let host = Host {
        data_dir: live.data_dir,
        store: live.store,
        objects: live.objects,
        apps: Some((live.apps, live.on_activate)),
        input,
        key_backup: None.into(),
        say: Box::new(move |to, text| {
            let mut frame = Vec::with_capacity(text.len() + 5);
            frame.push(match to {
                Stream::Out => OUT,
                Stream::Err => ERR,
            });
            let _ = send(&mut frame, text.as_bytes());
            let mut stream = lines.lock().unwrap_or_else(|p| p.into_inner());
            // The command is carried out whether or not anybody still listens.
            let _ = stream.write_all(&frame);
            sentinel_auth::secret::wipe(&mut frame);
        }),
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(&args, &host)))
        .unwrap_or_else(|_| Err(fail("the controller failed on this command; see its log")));
    drop(place);
    let _ = end(
        &mut stream,
        outcome
            .as_ref()
            .copied()
            .map_err(|error| error.message.as_str()),
    );
}

fn execute(args: &[u8], host: &Host) -> Result<(), Error> {
    let args: Vec<String> =
        serde_json::from_slice(args).map_err(|_| fail("the command cannot be read"))?;
    let parsed = Cli::try_parse_from(std::iter::once("sentinel".to_owned()).chain(args));
    let Ok(Cli {
        command: Command::Admin(args),
    }) = parsed
    else {
        return Err(fail(concat!(
            "the running controller (",
            env!("CARGO_PKG_VERSION"),
            ") does not know this command; use the program of the same release"
        )));
    };
    if !takes(&args.command) {
        return Err(super::elsewhere());
    }
    carry_out(&args.command, host)
}
