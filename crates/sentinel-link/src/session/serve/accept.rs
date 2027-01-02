//! A connection from its first byte to its hello.

use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

use sentinel_auth::secret::Digest;
use sentinel_core::WorkerId;
use sentinel_protocol::negotiate::{Hello, Negotiated};

use super::{BulkSession, WorkerSession};
use crate::{
    Error, Result,
    identity::fingerprint_of,
    session::{
        messages::{Capacity, ClientMessage, Rejection, ServerMessage},
        transport::{configure, handshake, linger, split},
    },
    tls,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub worker: WorkerId,
    pub pool: sentinel_core::PoolId,
    pub negotiated: Negotiated,
}

pub trait Admission: Send + Sync {
    /// Judges the hello of a worker whose certificate the handshake accepted.
    fn admit(
        &self,
        fingerprint: &Digest,
        worker: WorkerId,
        hello: &Hello,
        capacity: Capacity,
    ) -> std::result::Result<Admitted, Rejection>;
}

pub enum Accepted {
    Control(WorkerSession),
    Bulk(BulkSession),
}

pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

pub fn accept(
    socket: TcpStream,
    server: &tls::Server,
    admission: &dyn Admission,
) -> Result<Accepted> {
    let accepted = accept_within(socket, server, admission, HANDSHAKE_DEADLINE)?;
    if let Accepted::Control(session) = &accepted {
        session.welcome()?;
    }
    Ok(accepted)
}

/// Takes one connection to its hello, all of it within `deadline`. A control session still has to be welcomed.
pub fn accept_within(
    socket: TcpStream,
    server: &tls::Server,
    admission: &dyn Admission,
    deadline: Duration,
) -> Result<Accepted> {
    let until = Instant::now() + deadline;
    configure(&socket)?;
    let mut conn = rustls::Connection::Server(server.greet(&socket, until)?);
    if let Err(error) = handshake(&mut conn, &socket, until) {
        linger(&socket, until);
        return Err(error);
    }
    let fingerprint = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(fingerprint_of)
        .ok_or(Error::Protocol("no client certificate"))?;
    let (tx, mut rx) = split(conn, socket)?;
    let first = rx.recv_until::<ClientMessage>(until)?;
    match first {
        ClientMessage::Hello {
            hello,
            worker,
            capacity,
        } => {
            let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Protocol("worker id"))?;
            match admission.admit(&fingerprint, worker, &hello, capacity) {
                Ok(admitted) => Ok(Accepted::Control(WorkerSession {
                    rx,
                    tx,
                    admitted,
                    fingerprint,
                    capacity,
                    profiled: false,
                })),
                Err(rejection) => {
                    let _ = tx.send(&ServerMessage::Reject(rejection));
                    Err(Error::Rejected(rejection))
                }
            }
        }
        ClientMessage::BulkHello { worker } => {
            let worker = WorkerId::from_bytes(worker).map_err(|_| Error::Protocol("worker id"))?;
            Ok(Accepted::Bulk(BulkSession {
                rx,
                tx,
                worker,
                fingerprint,
            }))
        }
        _ => Err(Error::Protocol("expected hello")),
    }
}

pub fn listen(addr: SocketAddr) -> Result<TcpListener> {
    Ok(TcpListener::bind(addr)?)
}
