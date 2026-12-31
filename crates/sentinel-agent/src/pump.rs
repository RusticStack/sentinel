//! The output of a step on its way to the worker.

use std::{
    fs::File,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_protocol::agent::{Reply, Stream};

use crate::stream::{Writer, send};

/// How long an exited step's pipes may stay open (a background child holding them) before its end is told.
const DRAIN: Duration = Duration::from_millis(500);

/// Bytes one read of an output pipe takes.
pub(crate) const PUMP_CHUNK: usize = 64 << 10;

/// The thread that forwards one output pipe of a step, as the step's end sees it. The worker reads only as fast as
/// it can store, so what a step printed last may still be here when the step is gone.
pub(crate) struct Pump {
    pipe: Arc<File>,
    progress: Arc<Progress>,
}

#[derive(Default)]
pub(crate) struct Progress {
    /// Set before bytes are taken off the pipe, cleared once they are sent: a pipe seen empty while this is clear
    /// has nothing on its way.
    busy: AtomicBool,
    /// Bytes sent; `u64::MAX` once the thread is done.
    sent: AtomicU64,
}

impl Pump {
    pub(crate) fn start(
        pipe: File,
        writer: Writer,
        id: u32,
        stream: Stream,
        eof: mpsc::Sender<()>,
    ) -> Pump {
        let pump = Pump {
            pipe: Arc::new(pipe),
            progress: Arc::default(),
        };
        let (pipe, progress) = (Arc::clone(&pump.pipe), Arc::clone(&pump.progress));
        thread::spawn(move || {
            let mut buf = vec![0u8; PUMP_CHUNK];
            loop {
                if !wait_readable(&pipe) {
                    continue;
                }
                progress.busy.store(true, Ordering::SeqCst);
                let n = match read(&pipe, &mut buf) {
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
    pub(crate) fn settle(&self) {
        let sent = || self.progress.sent.load(Ordering::SeqCst);
        // One chunk more than the pipe holds: the one the thread may have in hand.
        let enough = sent().saturating_add(self.pending() + PUMP_CHUNK as u64);
        while (self.pending() > 0 || self.progress.busy.load(Ordering::SeqCst)) && sent() < enough {
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// Bytes waiting in the pipe.
    fn pending(&self) -> u64 {
        pending(&self.pipe).unwrap_or(0)
    }
}

/// Waits until all a step printed has been sent, once the step itself has ended.
pub(crate) fn drain(pumps: &[Pump], eof: &mpsc::Receiver<()>) {
    // Every pipe, unless a background child keeps one open.
    let deadline = Instant::now() + DRAIN;
    for _ in pumps {
        if eof
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_err()
        {
            break;
        }
    }
    for pump in pumps {
        pump.settle();
    }
}

cfg_select! {
    windows => {
        use std::{
            os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
            ptr::{null, null_mut},
        };
        use windows_sys::Win32::{
            Foundation::{ERROR_BROKEN_PIPE, ERROR_IO_PENDING},
            Storage::FileSystem::ReadFile,
            System::{
                IO::{GetOverlappedResult, OVERLAPPED},
                Pipes::PeekNamedPipe,
                Threading::CreateEventW,
            },
        };

        fn pending(pipe: &File) -> io::Result<u64> {
            let mut waiting = 0;
            // SAFETY: `pipe` is open and `waiting` is a writable integer; the other places may be absent.
            let ok = unsafe {
                PeekNamedPipe(pipe.as_raw_handle(), null_mut(), 0, null_mut(), &mut waiting, null_mut())
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(waiting.into())
        }

        /// Blocks until something happened to `pipe`, and says whether a read would return at once. A read of no bytes
        /// waits for the first ones and takes none, but a write of no bytes ends it too.
        fn wait_readable(pipe: &File) -> bool {
            read(pipe, &mut []).is_err() || pending(pipe).map_or(true, |bytes| bytes > 0)
        }

        /// The pipe is opened for overlapped reads. The system does one call at a time on any other handle, so a look at
        /// what is in the pipe would wait for the read that waits for more.
        fn read(pipe: &File, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: no name and no attributes.
            let event = unsafe { CreateEventW(null(), 1, 0, null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a fresh handle that nothing else owns.
            let event = unsafe { OwnedHandle::from_raw_handle(event) };
            let mut state = OVERLAPPED {
                hEvent: event.as_raw_handle(),
                ..Default::default()
            };
            let mut taken = 0;
            // SAFETY: `buf`, `state` and the event stay where they are until the read has ended, which the wait below sees.
            let ok = unsafe {
                let started = ReadFile(
                    pipe.as_raw_handle(),
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len()).unwrap_or(u32::MAX),
                    null_mut(),
                    &mut state,
                );
                if started == 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) && !buf.is_empty() {
                        return Ok(0);
                    }
                    if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                        return Err(e);
                    }
                }
                GetOverlappedResult(pipe.as_raw_handle(), &state, &mut taken, 1)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(taken as usize)
        }
    }
    _ => {
        use std::{io::Read, os::fd::AsRawFd};

        fn read(mut pipe: &File, buf: &mut [u8]) -> io::Result<usize> {
            pipe.read(buf)
        }

        fn pending(pipe: &File) -> io::Result<u64> {
            let mut waiting: libc::c_int = 0;
            // SAFETY: `pipe` is open and `waiting` is the int FIONREAD writes.
            let rc = unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD as _, &mut waiting) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(u64::try_from(waiting).unwrap_or(0))
        }

        /// Blocks until a read of `pipe` would return at once, with bytes, its end or an error.
        fn wait_readable(pipe: &File) -> bool {
            let mut poll = libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `poll` is one valid pollfd for the call. A failure leaves the wait to the read itself.
            unsafe { libc::poll(&mut poll, 1, -1) };
            true
        }
    }
}
