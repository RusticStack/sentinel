//! The connection beside the control one, for what is large.

use std::{
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

use sentinel_core::WorkerId;

use super::{
    Executor, Link, dial_tls,
    inbound::{Inbound, handle_bulk_message},
};
use crate::{
    Result,
    address::Host,
    session::{
        HEARTBEAT_DEADLINE,
        messages::{ArtifactCode, ClientMessage, ServerMessage},
        remote::LinkRemote,
        transport::{Receiver, Sender, split},
    },
    tls,
};

impl Link {
    pub fn bulk_dialer(&self) -> BulkDialer {
        BulkDialer {
            addr: self.addr,
            host: self.host.clone(),
            client: self.client.clone(),
            worker: self.worker,
            remote: Arc::clone(&self.remote),
        }
    }
}

/// How long a bulk link rests before it asks `until` unprompted. [`BulkDialer::close`] ends the rest.
const BULK_REST: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct BulkDialer {
    addr: SocketAddr,
    host: Host,
    client: tls::Client,
    worker: WorkerId,
    remote: Arc<LinkRemote>,
}

impl BulkDialer {
    pub fn open(&self) -> Result<BulkLink> {
        let socket = TcpStream::connect_timeout(&self.addr, HEARTBEAT_DEADLINE)?;
        let conn = dial_tls(&socket, &self.host, &self.client)?;
        let (tx, rx) = split(conn, socket)?;
        tx.send(&ClientMessage::BulkHello {
            worker: *self.worker.as_bytes(),
        })?;
        self.remote.attach_bulk(tx.clone());
        Ok(BulkLink {
            rx,
            tx,
            worker: self.worker,
            remote: Arc::clone(&self.remote),
        })
    }
}

impl BulkDialer {
    /// Closes the link that is open now. One whose `until` was true before this call does not outlive it: a link
    /// that is attached only later asks before it reads.
    pub fn close(&self) {
        let slot = self.remote.bulk.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(bulk) = &slot.sender {
            bulk.close();
        }
    }
}

pub struct BulkLink {
    rx: Receiver,
    tx: Sender,
    worker: WorkerId,
    remote: Arc<LinkRemote>,
}

impl BulkLink {
    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn worker(&self) -> WorkerId {
        self.worker
    }

    pub fn close(&self) {
        self.tx.close();
    }

    pub fn run(&mut self, executor: &dyn Executor, mut until: impl FnMut() -> bool) -> Result<()> {
        let mut state = Inbound::default();
        let outcome = loop {
            if until() {
                break Ok(());
            }
            match self.rx.recv_timeout::<ServerMessage>(BULK_REST) {
                Ok(None) => continue,
                Ok(Some(message)) => {
                    if let Err(error) =
                        handle_bulk_message(message, executor, &mut state, &self.remote)
                    {
                        break Err(error);
                    }
                }
                Err(error) => break Err(error),
            }
        };
        // Closed first: a frame that finds this connection until it is detached must fail, not vanish into it.
        self.tx.close();
        self.remote.detach_bulk();
        self.remote.router.fail(Some(&self.tx));
        self.remote.handoffs.fail(Some(&self.tx));
        for (attempt, name) in self.remote.stranded(&self.tx) {
            // Nobody refused it: begun again, it takes the connection that is left or the next session.
            executor.artifact_verdict(attempt, &name, ArtifactCode::Interrupted);
        }
        executor.bulk_detached();
        outcome
    }
}
