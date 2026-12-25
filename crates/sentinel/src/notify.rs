//! What systemd is told about a service of `Type=notify`: that it is ready, and its status line. One datagram to the
//! socket systemd names; nothing at all without one.

use std::os::{
    linux::net::SocketAddrExt,
    unix::net::{SocketAddr, UnixDatagram},
};

pub struct Notifier(Option<UnixDatagram>);

impl Notifier {
    pub fn from_env() -> Notifier {
        Notifier(std::env::var("NOTIFY_SOCKET").ok().and_then(|path| {
            let address = match path.strip_prefix('@') {
                Some(name) => SocketAddr::from_abstract_name(name),
                None => SocketAddr::from_pathname(&path),
            };
            let socket = UnixDatagram::unbound().ok()?;
            socket.connect_addr(&address.ok()?).ok()?;
            // A full queue must not hold up the thread that reports.
            socket.set_nonblocking(true).ok()?;
            Some(socket)
        }))
    }

    pub fn send(&self, state: &str) {
        if let Some(socket) = &self.0 {
            let _ = socket.send(state.as_bytes());
        }
    }
}
