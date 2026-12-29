//! One TLS connection as a sending and a receiving half, and the handshake before that.

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_protocol::limits::MAX_CONTROL_MESSAGE_BYTES;
use serde::{Deserialize, Serialize};

use super::{HEARTBEAT_DEADLINE, messages::SensitiveFrame};
use crate::{Error, Result, codec, tls};

const TLS_READ_BYTES: usize = 16 * 1024 + 512;

pub(super) struct Shared {
    /// Held only while bytes move between the connection and a buffer, never across a socket call: the reader
    /// needs it for every read, so a writer blocked on a full socket must not have it.
    conn: Mutex<rustls::Connection>,
    /// Held for a whole write, socket call included, so records leave in the order they were encrypted. It owns the
    /// encrypted bytes of that write. Taken before `conn`; whoever holds `conn` may only try it.
    writer: Mutex<Vec<u8>>,
    sock: TcpStream,
    out: AtomicU64,
    in_: AtomicU64,
}

impl Shared {
    fn bytes(&self) -> (u64, u64) {
        (
            self.out.load(Ordering::Relaxed),
            self.in_.load(Ordering::Relaxed),
        )
    }

    fn try_writer(&self) -> Option<MutexGuard<'_, Vec<u8>>> {
        match self.writer.try_lock() {
            Ok(writer) => Some(writer),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Writes out what was encrypted and leaves the buffer empty for the next write.
    fn flush(&self, encrypted: &mut Vec<u8>) -> std::io::Result<()> {
        let written = (&self.sock).write_all(encrypted);
        encrypted.clear();
        written
    }
}

/// Moves the records the connection has ready into `out`; no socket is involved.
fn take_records(conn: &mut rustls::Connection, out: &mut Vec<u8>) -> std::io::Result<()> {
    while conn.wants_write() {
        conn.write_tls(out)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct Sender(pub(super) Arc<Shared>);

thread_local! {
    static ENCODE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Sender {
    pub fn send<M: Serialize>(&self, message: &M) -> Result<()> {
        self.send_inner(message, false, None)
    }

    /// `BUSY` at once when another write is in progress, otherwise a write bounded by `within`.
    pub(crate) fn send_bounded<M: Serialize>(&self, message: &M, within: Duration) -> Result<()> {
        self.send_inner(message, false, Some(within))
    }

    #[cfg(feature = "controller")]
    pub(crate) fn send_sensitive<M: Serialize>(&self, message: &M) -> Result<()> {
        self.send_inner(message, true, None)
    }

    fn send_inner<M: Serialize>(
        &self,
        message: &M,
        sensitive: bool,
        bound: Option<Duration>,
    ) -> Result<()> {
        ENCODE.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            scratch.clear();
            scratch.extend_from_slice(&[0; 4]);
            if sensitive {
                // A buffer that grows leaves its old bytes behind, and nothing wipes those.
                scratch.reserve(MAX_CONTROL_MESSAGE_BYTES);
            }
            let mut buffer = codec::append(message, std::mem::take(&mut *scratch))?;
            let len = buffer.len() - 4;
            let outcome = if len > MAX_CONTROL_MESSAGE_BYTES {
                Err(Error::Protocol("frame too large"))
            } else {
                buffer[..4].copy_from_slice(&(len as u32).to_be_bytes());
                self.write_frame(&buffer, bound)
            };
            if sensitive {
                buffer.fill(0);
            }
            *scratch = buffer;
            outcome
        })
    }

    fn write_frame(&self, frame: &[u8], bound: Option<Duration>) -> Result<()> {
        let mut encrypted = match bound {
            None => self.0.writer.lock().unwrap_or_else(|p| p.into_inner()),
            Some(_) => self.0.try_writer().ok_or(Error::Internal(BUSY))?,
        };
        if let Some(within) = bound {
            let _ = self.0.sock.set_write_timeout(Some(within));
        }
        let written = (|| -> Result<()> {
            {
                let mut conn = self.0.conn.lock().unwrap_or_else(|p| p.into_inner());
                let mut rest = frame;
                // The connection takes at most its own buffer at a time, which a frame's records can pass.
                while !rest.is_empty() {
                    let taken = conn.writer().write(rest)?;
                    if taken == 0 {
                        return Err(Error::Lost);
                    }
                    rest = &rest[taken..];
                    take_records(&mut conn, &mut encrypted)?;
                }
            }
            Ok(self.0.flush(&mut encrypted)?)
        })();
        if bound.is_some() {
            let _ = self.0.sock.set_write_timeout(Some(HEARTBEAT_DEADLINE));
        }
        drop(encrypted);
        match written {
            Ok(()) => {
                self.0.out.fetch_add(frame.len() as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(error) => {
                self.close();
                Err(match error {
                    Error::Io(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        Error::Lost
                    }
                    error => error,
                })
            }
        }
    }

    pub fn bytes(&self) -> (u64, u64) {
        self.0.bytes()
    }

    pub fn close(&self) {
        let _ = self.0.sock.shutdown(Shutdown::Both);
    }

    pub fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.0.sock.peer_addr()
    }
}

pub struct Receiver {
    shared: Arc<Shared>,
    sock: TcpStream,
    plain: Vec<u8>,
    tls: Box<[u8; TLS_READ_BYTES]>,
    timeout: Option<Duration>,
    /// The size of the frame that was taken last.
    taken: usize,
}

impl Receiver {
    pub(super) fn taken(&self) -> usize {
        self.taken
    }

    fn take_frame<M: for<'de> Deserialize<'de> + SensitiveFrame>(&mut self) -> Result<Option<M>> {
        if self.plain.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.plain[0], self.plain[1], self.plain[2], self.plain[3]])
            as usize;
        if len == 0 || len > MAX_CONTROL_MESSAGE_BYTES {
            return Err(Error::Protocol("frame length"));
        }
        if self.plain.len() < 4 + len {
            return Ok(None);
        }
        let message: M = codec::decode(&self.plain[4..4 + len])?;
        if message.is_sensitive() {
            self.plain[..4 + len].fill(0);
        }
        self.plain.drain(..4 + len);
        self.taken = len;
        Ok(Some(message))
    }

    fn drain_plaintext(&mut self) -> Result<bool> {
        let mut conn = self.shared.conn.lock().unwrap_or_else(|p| p.into_inner());
        let mut got = false;
        loop {
            let start = self.plain.len();
            self.plain.resize(start + TLS_READ_BYTES, 0);
            match conn.reader().read(&mut self.plain[start..]) {
                Ok(0) => {
                    self.plain.truncate(start);
                    return Err(Error::Lost);
                }
                Ok(n) => {
                    self.plain.truncate(start + n);
                    got = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.plain.truncate(start);
                    return Ok(got);
                }
                Err(e) => {
                    self.plain.truncate(start);
                    return Err(e.into());
                }
            }
        }
    }

    pub(crate) fn recv_timeout<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<M>> {
        let started = Instant::now();
        loop {
            if let Some(message) = self.take_frame()? {
                return Ok(Some(message));
            }
            if self.drain_plaintext()? {
                continue;
            }
            if started.elapsed() >= timeout {
                return Ok(None);
            }
            if self.timeout != Some(timeout) {
                self.sock
                    .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
                self.timeout = Some(timeout);
            }
            let read = (&self.sock).read(&mut self.tls[..]);
            if !self.decrypt(read)? {
                return Ok(None);
            }
        }
    }

    /// The next message whose bytes have already arrived, socket buffer included; `None` without waiting for more.
    pub(super) fn recv_ready<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
    ) -> Result<Option<M>> {
        loop {
            if let Some(message) = self.take_frame()? {
                return Ok(Some(message));
            }
            if self.drain_plaintext()? {
                continue;
            }
            let read = read_now(&self.sock, &mut self.tls[..]);
            if !self.decrypt(read)? {
                return Ok(None);
            }
        }
    }

    /// Takes one socket read into the connection; `false` when the read found nothing.
    fn decrypt(&mut self, read: std::io::Result<usize>) -> Result<bool> {
        let n = match read {
            Ok(0) => return Err(Error::Lost),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(false);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return Err(Error::Lost);
            }
            Err(e) => return Err(e.into()),
        };
        let mut conn = self.shared.conn.lock().unwrap_or_else(|p| p.into_inner());
        let mut slice = &self.tls[..n];
        self.shared.in_.fetch_add(n as u64, Ordering::Relaxed);
        while !slice.is_empty() {
            let stalled = match conn.read_tls(&mut slice) {
                Ok(0) => true,
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => true,
                Err(e) => return Err(e.into()),
            };
            if stalled {
                conn.process_new_packets().map_err(|e| tls::failure(&e))?;
                let before = self.plain.len();
                move_plaintext(&mut conn, &mut self.plain)?;
                if self.plain.len() == before && conn.read_tls(&mut slice).is_err() {
                    return Err(Error::Protocol("tls buffer"));
                }
            }
        }
        conn.process_new_packets().map_err(|e| tls::failure(&e))?;
        // What reading made the connection owe the peer (a key update's answer) leaves now, or with the write in
        // progress or the next one: waiting for the writer here would stop the reads the peer's own write waits for.
        if conn.wants_write()
            && let Some(mut encrypted) = self.shared.try_writer()
        {
            take_records(&mut conn, &mut encrypted)?;
            drop(conn);
            self.shared.flush(&mut encrypted)?;
        }
        Ok(true)
    }

    /// One message by `until`, however slowly its bytes arrive.
    pub(super) fn recv_until<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
        until: Instant,
    ) -> Result<M> {
        self.timeout = None;
        loop {
            if let Some(message) = self.recv_ready()? {
                return Ok(message);
            }
            let read = Until(&self.sock, until).read(&mut self.tls[..]);
            if !self.decrypt(read)? {
                return Err(Error::Lost);
            }
        }
    }

    pub(crate) fn recv<M: for<'de> Deserialize<'de> + SensitiveFrame>(
        &mut self,
        deadline: Duration,
    ) -> Result<M> {
        self.recv_timeout(deadline)?.ok_or(Error::Lost)
    }
}

/// One read of what the socket already holds. The descriptor is shared with the sender, so it cannot be switched
/// to non-blocking for this.
#[cfg(unix)]
fn read_now(sock: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open for as long as `sock` is borrowed, and the pointer and length are those of
    // `buf`, which the call only writes within.
    let read = unsafe {
        libc::recv(
            sock.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
        )
    };
    usize::try_from(read).map_err(|_| std::io::Error::last_os_error())
}

#[cfg(not(unix))]
fn read_now(sock: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    let timeout = sock.read_timeout()?;
    sock.set_read_timeout(Some(Duration::from_millis(1)))?;
    let mut reader = sock;
    let read = reader.read(buf);
    sock.set_read_timeout(timeout)?;
    read
}

fn move_plaintext(conn: &mut rustls::Connection, plain: &mut Vec<u8>) -> Result<()> {
    loop {
        let start = plain.len();
        plain.resize(start + TLS_READ_BYTES, 0);
        match conn.reader().read(&mut plain[start..]) {
            Ok(0) => {
                plain.truncate(start);
                return Ok(());
            }
            Ok(n) => plain.truncate(start + n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                plain.truncate(start);
                return Ok(());
            }
            Err(e) => {
                plain.truncate(start);
                return Err(e.into());
            }
        }
    }
}

pub(super) fn split(conn: rustls::Connection, sock: TcpStream) -> Result<(Sender, Receiver)> {
    let reader = sock.try_clone()?;
    let shared = Arc::new(Shared {
        conn: Mutex::new(conn),
        writer: Mutex::new(Vec::new()),
        sock,
        out: AtomicU64::new(0),
        in_: AtomicU64::new(0),
    });
    Ok((
        Sender(Arc::clone(&shared)),
        Receiver {
            shared,
            sock: reader,
            plain: Vec::with_capacity(4096),
            tls: Box::new([0; TLS_READ_BYTES]),
            timeout: None,
            taken: 0,
        },
    ))
}

/// A socket whose reads end at one instant, however many of them the peer makes necessary.
struct Until<'a>(&'a TcpStream, Instant);

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        let mut socket = self.0;
        socket.read(buf)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut socket = self.0;
        socket.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn handshake(
    conn: &mut rustls::Connection,
    socket: &TcpStream,
    until: Instant,
) -> Result<()> {
    use std::io::ErrorKind;
    match conn.complete_io(&mut Until(socket, until)) {
        Ok(_) => Ok(()),
        Err(error) => Err(
            match error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
            {
                Some(error) => tls::failure(error),
                None => match error.kind() {
                    ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe => Error::NoAnswer,
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => Error::Lost,
                    _ => error.into(),
                },
            },
        ),
    }
}

/// Lets the peer read the alert that ended its handshake. It has already sent more by then, and closing a socket
/// with unread bytes resets the connection, which can overtake the alert.
pub(super) fn linger(socket: &TcpStream, until: Instant) {
    const LINGER: Duration = Duration::from_secs(1);
    const MAX_UNREAD: usize = 64 << 10;
    let _ = socket.shutdown(Shutdown::Write);
    let mut reader = Until(socket, until.min(Instant::now() + LINGER));
    let mut sink = [0u8; 2048];
    let mut unread = 0;
    while unread < MAX_UNREAD {
        match reader.read(&mut sink) {
            Ok(0) | Err(_) => return,
            Ok(n) => unread += n,
        }
    }
}

pub(super) fn configure(socket: &TcpStream) -> Result<()> {
    socket.set_write_timeout(Some(HEARTBEAT_DEADLINE))?;
    socket.set_nodelay(true)?;
    Ok(())
}

pub const BUSY: &str = "sender busy";

pub fn is_busy(error: &Error) -> bool {
    matches!(error, Error::Internal(BUSY))
}

#[cfg(test)]
mod tests {
    use std::{assert_matches, net::TcpListener, sync::mpsc, thread};

    use sentinel_core::{AttemptId, Fence, JobId, RunId, TenantId, UnixMillis};

    use super::*;
    use crate::session::{
        link::dial_tls,
        messages::{Offer, ServerMessage},
        serve::{DISPATCH_WRITE_BOUND, offer},
        tests::{answer, everyone, here, tls_ends, tls_pair},
    };

    #[test]
    fn both_directions_can_be_full_at_once() {
        const FRAMES: u32 = 400;
        let (client, server) = tls_ends();
        let body = vec![7u8; 48 * 1024];
        thread::scope(|scope| {
            for (tx, mut rx) in [client, server] {
                tx.0.sock
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let body = &body;
                scope.spawn(move || {
                    for seq in 0..FRAMES {
                        tx.send(&ServerMessage::Spec {
                            attempt: [1; 16],
                            seq,
                            last: false,
                            bytes: body.clone(),
                        })
                        .expect("the peer keeps reading");
                    }
                });
                scope.spawn(move || {
                    // By now both writers sit in a full socket, and only reading lets either go on.
                    thread::sleep(Duration::from_millis(300));
                    for expected in 0..FRAMES {
                        let ServerMessage::Spec { seq, .. } =
                            rx.recv(Duration::from_secs(5)).unwrap()
                        else {
                            panic!("only spec frames were sent");
                        };
                        assert_eq!(seq, expected);
                    }
                });
            }
        });
    }

    #[test]
    fn a_send_to_a_peer_that_never_reads_fails_within_the_write_timeout() {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server(server_identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = TcpStream::connect(addr).unwrap();
            let _conn = dial_tls(&socket, &here(), &client).unwrap();
            thread::sleep(Duration::from_secs(10));
            drop(socket);
        });
        let (socket, _) = listener.accept().unwrap();
        let conn = answer(&server, &socket).unwrap();
        socket
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let (tx, _rx) = split(conn, socket).unwrap();
        let started = Instant::now();
        let big = vec![0u8; 48 * 1024];
        let failed = loop {
            if let Err(error) = tx.send(&ServerMessage::Spec {
                attempt: [1; 16],
                seq: 0,
                last: false,
                bytes: big.clone(),
            }) {
                break error;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "never blocked");
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_matches!(failed, Error::Lost | Error::Io(_), "{failed}");
        let again = Instant::now();
        assert!(
            tx.send(&ServerMessage::NoSpec { attempt: [1; 16] })
                .is_err()
        );
        assert!(again.elapsed() < Duration::from_millis(150));
        drop(peer);
    }

    fn sender_to_a_peer_that_never_reads() -> (Sender, thread::JoinHandle<()>) {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server(server_identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = TcpStream::connect(addr).unwrap();
            let _conn = dial_tls(&socket, &here(), &client).unwrap();
            thread::sleep(Duration::from_secs(10));
        });
        let (socket, _) = listener.accept().unwrap();
        let conn = answer(&server, &socket).unwrap();
        (split(conn, socket).unwrap().0, peer)
    }

    #[test]
    fn a_bounded_send_to_a_peer_that_never_reads_fails_fast_and_closes() {
        let (tx, peer) = sender_to_a_peer_that_never_reads();
        let big = vec![0u8; 48 * 1024];
        let overall = Instant::now();
        let (failed, took) = loop {
            let started = Instant::now();
            if let Err(error) = tx.send_bounded(
                &ServerMessage::Spec {
                    attempt: [1; 16],
                    seq: 0,
                    last: false,
                    bytes: big.clone(),
                },
                DISPATCH_WRITE_BOUND,
            ) {
                break (error, started.elapsed());
            }
            assert!(overall.elapsed() < Duration::from_secs(10), "never blocked");
        };
        assert_matches!(failed, Error::Lost | Error::Io(_), "{failed}");
        assert!(!is_busy(&failed));
        assert!(took < Duration::from_secs(2), "{took:?}");
        let again = Instant::now();
        let next = tx
            .send_bounded(
                &ServerMessage::NoSpec { attempt: [1; 16] },
                DISPATCH_WRITE_BOUND,
            )
            .unwrap_err();
        assert!(!is_busy(&next));
        assert!(again.elapsed() < Duration::from_millis(200));
        drop(peer);
    }

    #[test]
    fn a_bounded_send_skips_a_busy_connection_without_closing_it() {
        let (tx, _rx) = tls_pair();
        let held = tx.0.writer.lock().unwrap();
        let started = Instant::now();
        let refused = tx
            .send_bounded(
                &ServerMessage::NoSpec { attempt: [2; 16] },
                DISPATCH_WRITE_BOUND,
            )
            .unwrap_err();
        assert!(is_busy(&refused), "{refused}");
        assert!(started.elapsed() < Duration::from_millis(100));
        drop(held);
        tx.send_bounded(
            &ServerMessage::NoSpec { attempt: [2; 16] },
            DISPATCH_WRITE_BOUND,
        )
        .expect("busy must not have closed the connection");
    }

    #[test]
    fn an_offer_waits_for_the_write_in_progress_instead_of_returning_busy() {
        let (tx, mut rx) = tls_pair();
        let expected = Offer {
            attempt: AttemptId::new(),
            tenant: TenantId::new(),
            run: RunId::new(),
            job: JobId::new(),
            fence: Fence(7),
            lease_until: UnixMillis(123_456),
            cpu_millis: 2_000,
            memory_bytes: 4 << 30,
            image_digest: "sha256:test".into(),
            image_platform: "linux/amd64".into(),
            job_index: 3,
        };
        let message = ServerMessage::Offer(expected.to_wire());
        let held = tx.0.writer.lock().unwrap();
        let busy = tx.send_bounded(&message, DISPATCH_WRITE_BOUND).unwrap_err();
        assert!(is_busy(&busy), "{busy}");

        let (started_tx, started_rx) = mpsc::channel();
        let (sent_tx, sent_rx) = mpsc::channel();
        let sending = {
            let tx = tx.clone();
            let outgoing = expected.clone();
            thread::spawn(move || {
                started_tx.send(()).unwrap();
                sent_tx.send(offer(&tx, &outgoing)).unwrap();
            })
        };
        started_rx.recv().unwrap();
        assert_matches!(
            sent_rx.recv_timeout(Duration::from_millis(40)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the offer must wait for the writer rather than expire as BUSY"
        );
        drop(held);
        sent_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        sending.join().unwrap();
        let ServerMessage::Offer(wire) = rx.recv(Duration::from_secs(1)).unwrap() else {
            panic!("the delivered frame must be the offer");
        };
        assert_eq!(Offer::from_wire(wire).unwrap(), expected);
    }
}
