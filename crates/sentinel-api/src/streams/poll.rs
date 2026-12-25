//! What the stream thread sleeps on: a wake from another thread, a deadline, or a socket.

use std::{io, net::TcpStream, time::Duration};

#[cfg(target_os = "linux")]
mod sys {
    use std::{mem::MaybeUninit, os::fd::OwnedFd, sync::Arc};

    use rustix::{
        event::{
            EventfdFlags, Timespec,
            epoll::{self, CreateFlags, Event, EventData, EventFlags},
            eventfd,
        },
        io::Errno,
    };

    use super::*;

    const WAKE: u64 = u64::MAX;

    pub(crate) struct Poller(OwnedFd);

    #[derive(Clone)]
    pub(crate) struct Waker(Arc<OwnedFd>);

    impl Waker {
        pub(crate) fn wake(&self) {
            // Fails only when the counter is full, which is a wake already.
            let _ = rustix::io::write(&*self.0, &1u64.to_ne_bytes());
        }
    }

    impl Poller {
        pub(crate) fn new() -> io::Result<(Poller, Waker)> {
            let epoll = epoll::create(CreateFlags::CLOEXEC)?;
            let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
            // Edge-triggered: every wake is one event, and the counter never has to be read back.
            let flags = EventFlags::IN | EventFlags::ET;
            epoll::add(&epoll, &wake, EventData::new_u64(WAKE), flags)?;
            Ok((Poller(epoll), Waker(Arc::new(wake))))
        }

        /// Ends a wait when the socket can take bytes again after it refused some, and when its peer is gone.
        pub(crate) fn watch(&self, socket: &TcpStream, id: u64) -> io::Result<()> {
            let flags = EventFlags::OUT | EventFlags::RDHUP | EventFlags::ET;
            Ok(epoll::add(&self.0, socket, EventData::new_u64(id), flags)?)
        }

        /// Sleeps until something happens, at most `timeout`, and names the sockets whose peer is gone.
        pub(crate) fn wait(&mut self, timeout: Option<Duration>, _: bool, gone: &mut Vec<u64>) {
            let timeout = timeout.map(|t| Timespec {
                tv_sec: t.as_secs().min(3_600) as i64,
                tv_nsec: t.subsec_nanos().into(),
            });
            let mut events = [const { MaybeUninit::<Event>::uninit() }; 64];
            let ready = match epoll::wait(&self.0, &mut events, timeout.as_ref()) {
                Ok((ready, _)) => ready,
                Err(Errno::INTR) => return,
                // Never expected of a descriptor this thread owns; it must not become a busy loop.
                Err(_) => return std::thread::sleep(Duration::from_millis(50)),
            };
            let hung_up = EventFlags::RDHUP | EventFlags::HUP | EventFlags::ERR;
            for event in ready {
                // By value: the event is packed.
                let (flags, id) = (event.flags, event.data.u64());
                if id != WAKE && flags.intersects(hung_up) {
                    gone.push(id);
                }
            }
        }
    }

    /// Caps what the kernel holds for a reader that does not read; left alone it grows to several megabytes.
    pub(crate) fn bound_send_buffer(socket: &TcpStream, bytes: usize) {
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(socket, bytes);
    }
}

/// Elsewhere, where only development builds run: a wake is a flag, blocked sockets are tried again every few
/// milliseconds, and a peer that left is found by the next write.
#[cfg(not(target_os = "linux"))]
mod sys {
    use std::sync::{Arc, Condvar, Mutex};

    use super::*;

    pub(crate) struct Poller(Waker);

    #[derive(Clone)]
    pub(crate) struct Waker(Arc<(Mutex<bool>, Condvar)>);

    impl Waker {
        pub(crate) fn wake(&self) {
            *self.0.0.lock().unwrap_or_else(|p| p.into_inner()) = true;
            self.0.1.notify_one();
        }
    }

    impl Poller {
        pub(crate) fn new() -> io::Result<(Poller, Waker)> {
            let waker = Waker(Arc::new((Mutex::new(false), Condvar::new())));
            Ok((Poller(waker.clone()), waker))
        }

        pub(crate) fn watch(&self, _: &TcpStream, _: u64) -> io::Result<()> {
            Ok(())
        }

        pub(crate) fn wait(&mut self, timeout: Option<Duration>, blocked: bool, _: &mut Vec<u64>) {
            let longest = Duration::from_millis(if blocked { 20 } else { 60_000 });
            let (flag, wake) = &*self.0.0;
            let mut woken = flag.lock().unwrap_or_else(|p| p.into_inner());
            if !*woken {
                let timeout = timeout.unwrap_or(longest).min(longest);
                woken = wake
                    .wait_timeout(woken, timeout)
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
            *woken = false;
        }
    }

    pub(crate) fn bound_send_buffer(_: &TcpStream, _: usize) {}
}

pub(super) use sys::{Poller, Waker, bound_send_buffer};
