//! The messages of a worker's session and the two ends that exchange them.
//!
//! A session is one or two TLS connections of one worker. A frame is a big-endian `u32` length and one encoded message;
//! the length is checked against [`MAX_CONTROL_MESSAGE_BYTES`] before anything is allocated. A message
//! never gains a field and a variant is only appended, and a new one is sent only to a peer that negotiated the
//! protocol version it came with (docs/compatibility.md).
//!
//! **Opening.** The worker sends its [`Hello`] with its identifier and is answered with the negotiated version or a
//! [`Rejection`]. TLS handshake and hello share one absolute [`HANDSHAKE_DEADLINE`], so a peer that drips bytes gains
//! nothing.
//!
//! **Control and bulk.** The first connection is the control connection: beats, offers, acknowledgements, reports. The
//! second carries logs, specs, artifacts and cache objects, and is attached only while the same certificate has a live
//! control session. Each has its own TLS state and lock, so no amount of bulk data can delay a beat. Bulk messages are also
//! accepted on the control connection, for as long as the second one cannot be had; a control message on the bulk
//! connection ends it. An artifact, a transfer or a handoff stays on the connection it began on. When the bulk connection
//! is lost, a log goes back to its last acknowledged frame before it goes on.
//!
//! **Beats.** The worker pings every [`HEARTBEAT_INTERVAL`] with the attempts it holds. The answer renews their leases and
//! names those it must stop. Whichever end hears nothing for [`HEARTBEAT_DEADLINE`] gives the session up as
//! [`Error::Lost`]. A lease outlasts that by design, so work survives a reconnect. A write that blocks as long also ends
//! the session, and the dispatcher waits at most [`DISPATCH_WRITE_BOUND`] for a peer that does not read.
//!
//! **Errors on the wire** are fixed strings. A controller's store or path never reaches a worker.
//!
//! [`Error::Lost`]: crate::Error::Lost
//! [`Hello`]: sentinel_protocol::negotiate::Hello
//! [`MAX_CONTROL_MESSAGE_BYTES`]: sentinel_protocol::limits::MAX_CONTROL_MESSAGE_BYTES

use std::time::Duration;

mod copies;
mod fetches;
mod handoff;
mod inbox;
mod link;
mod messages;
mod remote;
mod serve;
mod transport;

pub use handoff::{EntryOpener, HandoffPlan};
#[cfg(feature = "controller")]
pub(crate) use link::disk_slack;
pub use link::{
    BulkDialer, BulkLink, Executor, Link, LoadSource, Reporter, connect, host_id, host_id_from,
    probe,
};
pub use messages::{
    ARTIFACT_MODE_BITS, ArtifactCode, Capacity, CheckoutSource, ClientMessage, JobContext,
    MAX_CACHE_CHUNK_BYTES, MAX_RUNNER_CONFIG_BYTES, MAX_SPEC_BYTES, Offer, Offered, Rejection,
    RunnerLeaseWire, SOURCE_ACCESS_WINDOW_MS, SPEC_CHUNK_BYTES, ServerMessage, TransportStats,
    WireContext, WireEvent, WireOffer,
};
pub use remote::{HandoffError, HandoffSink, LinkRemote, Route};
pub use serve::{
    Accepted, Admission, Admitted, ArtifactOfferReply, ArtifactReply, Beat, BulkSession,
    CacheSource, DISPATCH_WRITE_BOUND, HANDSHAKE_DEADLINE, LogVerdict, SessionHandler,
    WorkerSession, accept, accept_within, cancel, exposed, listen, offer, prefetch, push,
    send_context,
};
pub use transport::{BUSY, Receiver, Sender, is_busy};

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const HEARTBEAT_DEADLINE: Duration = Duration::from_secs(15);
pub const HEARTBEAT_MIN_INTERVAL: Duration = Duration::from_secs(1);
pub const HEARTBEAT_MAX_INTERVAL: Duration = Duration::from_millis(7_500);
const _: () = assert!(HEARTBEAT_MAX_INTERVAL.as_millis() * 2 <= HEARTBEAT_DEADLINE.as_millis());

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        net::{SocketAddr, TcpListener, TcpStream},
        sync::Arc,
        thread,
        time::Instant,
    };

    use sentinel_auth::secret::Digest;
    use sentinel_core::{JobId, Outcome, RepoId, RunId, TenantId, WorkerId};
    use sentinel_pipeline::EventValues;
    use sentinel_protocol::{cache::Trust, negotiate::Hello};
    use serde::Serialize;

    use super::*;
    use super::{
        link::dial_tls,
        transport::{handshake, split},
    };
    use crate::{Result, address::Host, codec, tls};

    pub(in crate::session) fn encoded<M: Serialize>(message: &M) -> Result<Vec<u8>> {
        codec::append(message, Vec::new())
    }

    pub(in crate::session) fn everyone() -> Arc<dyn tls::Roster> {
        Arc::new(|_: &Digest| Some(tls::Membership::Enrolled))
    }

    pub(in crate::session) fn here() -> Host {
        Host::Ip([127, 0, 0, 1].into())
    }

    pub(in crate::session) fn answer(
        server: &tls::Server,
        socket: &TcpStream,
    ) -> Result<rustls::Connection> {
        let until = Instant::now() + HEARTBEAT_DEADLINE;
        let mut conn = rustls::Connection::Server(server.greet(socket, until)?);
        handshake(&mut conn, socket, until)?;
        Ok(conn)
    }

    pub(in crate::session) fn tls_pair() -> (Sender, Receiver) {
        let ((client, _), (_, server)) = tls_ends();
        (client, server)
    }

    /// Both ends of one connection, the client's first.
    pub(in crate::session) fn tls_ends() -> ((Sender, Receiver), (Sender, Receiver)) {
        let server_identity = crate::identity::Identity::generate("controller").unwrap();
        let pin = server_identity.fingerprint();
        let server = crate::tls::server(server_identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("worker").unwrap(), pin)
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let conn = answer(&server, &socket).unwrap();
            split(conn, socket).unwrap()
        });
        let socket = TcpStream::connect(addr).unwrap();
        let conn = dial_tls(&socket, &here(), &client).unwrap();
        (split(conn, socket).unwrap(), accept.join().unwrap())
    }

    pub(in crate::session) fn context(trust: Trust) -> JobContext {
        JobContext {
            outputs: Vec::new(),
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: RunId::new(),
            repo: RepoId::new(),
            repo_name: "org/repo".to_string(),
            job: JobId::new(),
            job_name: "test".to_string(),
            sha: "0".repeat(40),
            event: EventValues {
                name: "pull_request".to_string(),
                ref_name: "refs/pull/7/merge".to_string(),
                key: "pr-7".to_string(),
                pr_number: Some(7),
                head_ref: Some("topic".to_string()),
                base_sha: Some("1".repeat(40)),
                ..EventValues::default()
            },
            cancelled: false,
            needs: vec![("build".to_string(), Outcome::Passed)],
            tenant: TenantId::new(),
            trust,
            reuse_fresh: false,
            storage: Default::default(),
            usual: None,
        }
    }

    // What a peer may send, and what a session ends over. A frame length
    // outside the bound, a second hello, a held list past its bound, a pong out of sequence and a push past
    // its bound are protocol violations, so the tests drive the wire themselves: the
    // Hello the worker would send, then what it never would.

    pub(in crate::session) const MAX: u16 = sentinel_protocol::negotiate::SUPPORTED_MAX.0;

    pub(in crate::session) fn hello_range(min: u16, max: u16) -> Hello {
        Hello {
            protocol_min: sentinel_protocol::negotiate::ProtocolVersion(min),
            protocol_max: sentinel_protocol::negotiate::ProtocolVersion(max),
            capabilities: sentinel_protocol::negotiate::Capabilities::REQUIRED
                .union(sentinel_protocol::negotiate::Capabilities::OS_LINUX),
            arch: sentinel_protocol::negotiate::Arch::X86_64,
            software: "boundary".into(),
        }
    }

    pub(in crate::session) fn worker_hello() -> ClientMessage {
        ClientMessage::Hello {
            hello: hello_range(1, MAX),
            worker: *WorkerId::new().as_bytes(),
            capacity: Capacity {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
            },
        }
    }

    /// A peer that writes the wire format itself, so a test can send a length no worker sends.
    pub(in crate::session) struct Raw {
        conn: rustls::Connection,
        sock: TcpStream,
    }

    impl Raw {
        pub(super) fn connect(addr: SocketAddr, client: tls::Client) -> Raw {
            let sock = TcpStream::connect(addr).unwrap();
            let conn = dial_tls(&sock, &here(), &client).unwrap();
            Raw { conn, sock }
        }

        fn write(&mut self, bytes: &[u8]) {
            self.conn.writer().write_all(bytes).unwrap();
            while self.conn.wants_write() {
                self.conn.write_tls(&mut self.sock).unwrap();
            }
        }

        /// One frame whose declared length is `length`, whatever the body actually holds.
        pub(super) fn frame(&mut self, length: u32, body: &[u8]) {
            self.write(&length.to_be_bytes());
            self.write(body);
        }

        pub(super) fn send<M: Serialize>(&mut self, message: &M) {
            let body = encoded(message).unwrap();
            self.frame(body.len() as u32, &body);
        }
    }
}
