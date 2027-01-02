//! The controller's end: it admits a connection, answers what the worker sends, and pushes what it has for it.

use std::{collections::HashMap, mem::DropGuard, thread};

use sentinel_auth::secret::Digest;
use sentinel_cache::remote::{Refusal, Refused};
use sentinel_core::{AttemptId, Event, Fence, RunnerLeaseId, WorkerId};
use sentinel_protocol::{
    limits::{
        MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_NAME_BYTES,
        MAX_ARTIFACT_PATH_BYTES, MAX_LIST_ITEMS, MAX_LOG_FRAME_BYTES,
    },
    logs::{Frame, MAX_GAPS, Stream},
    negotiate::MAX_CANCEL_PUSH,
    summary::MAX_SUMMARY_BYTES,
};

use super::{
    HEARTBEAT_DEADLINE, HEARTBEAT_INTERVAL,
    copies::Copies,
    fetches::Fetches,
    handoff::Handoffs,
    inbox::{Arrival, Entry, Inbox, Taken},
    messages::{ArtifactCode, Capacity, ClientMessage, Offered, ServerMessage},
    transport::{Receiver, Sender},
};
use crate::{Error, Result};

mod accept;
mod handler;
mod push;

pub use accept::{
    Accepted, Admission, Admitted, HANDSHAKE_DEADLINE, accept, accept_within, listen,
};
pub use handler::{
    ArtifactOfferReply, ArtifactReply, Beat, CacheSource, LogVerdict, SessionHandler,
};
pub use push::{DISPATCH_WRITE_BOUND, cancel, exposed, offer, prefetch, push, send_context};

pub(super) const MAX_CACHE_TRANSFERS: usize = 4;

pub struct WorkerSession {
    rx: Receiver,
    tx: Sender,
    pub admitted: Admitted,
    pub fingerprint: Digest,
    capacity: Capacity,
    profiled: bool,
}

pub struct BulkSession {
    rx: Receiver,
    tx: Sender,
    pub worker: WorkerId,
    pub fingerprint: Digest,
}

impl BulkSession {
    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn serve(&mut self, handler: &dyn SessionHandler, alive: &dyn Fn() -> bool) -> Result<()> {
        let mut profiled = true;
        let source = Source::Bulk(&mut self.rx, alive);
        serve_connection(
            handler,
            self.worker,
            source,
            &mut profiled,
            Capacity::default(),
            &self.tx,
        )
    }
}

impl WorkerSession {
    pub fn sender(&self) -> Sender {
        self.tx.clone()
    }

    pub fn capacity(&self) -> Capacity {
        self.capacity
    }

    /// Tells the worker that it is in. It opens its bulk connection on this, so whoever serves that must know the
    /// session by now, and nothing else may be sent before it.
    pub fn welcome(&self) -> Result<()> {
        self.tx.send(&ServerMessage::Welcome {
            worker: *self.admitted.worker.as_bytes(),
            negotiated: self.admitted.negotiated,
            heartbeat_interval_ms: HEARTBEAT_INTERVAL.as_millis() as u32,
        })
    }

    pub fn serve(&mut self, handler: &dyn SessionHandler) -> Result<()> {
        let WorkerSession {
            rx,
            tx,
            profiled,
            capacity,
            ..
        } = self;
        let (worker, capacity) = (self.admitted.worker, *capacity);
        let tx = &*tx;
        let inbox = Inbox::new(handler.waiting_bytes());
        thread::scope(|scope| {
            let handling = thread::Builder::new()
                .name("sentinel-link-control".into())
                .spawn_scoped(scope, || {
                    // Also when a handler panics: a session that only answers beats would keep its jobs forever.
                    let _over = DropGuard::new((), |()| {
                        inbox.abandon();
                        tx.close();
                    });
                    let source = Source::Control(&inbox);
                    let served = serve_connection(handler, worker, source, profiled, capacity, tx);
                    if served.is_ok() {
                        DropGuard::dismiss(_over);
                    }
                    served
                })?;
            let received = receive(handler, worker, rx, tx, &inbox);
            // What arrived is still handled: a worker may have said how a job ended and gone.
            inbox.end();
            let handled = handling
                .join()
                .unwrap_or(Err(Error::Internal("control handler")));
            handled.and(received)
        })
    }
}

/// Reads the control connection and answers its beats. Everything else goes to `inbox`.
fn receive<'a>(
    handler: &'a dyn SessionHandler,
    worker: WorkerId,
    rx: &mut Receiver,
    tx: &Sender,
    inbox: &Inbox<'a>,
) -> Result<()> {
    loop {
        let message = rx
            .recv_timeout::<ClientMessage>(HEARTBEAT_DEADLINE)?
            .ok_or(Error::Lost)?;
        let entry = match message {
            ClientMessage::Ping { seq, held } => {
                if held.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("held list"));
                }
                let held = ids(&held)?;
                let beat = handler.ping(worker, &held)?;
                tx.send(&ServerMessage::Pong {
                    seq,
                    lease_until_ms: beat.lease_until.0,
                    stop: beat.stop.iter().map(|a| *a.as_bytes()).collect(),
                    cancel: Vec::new(),
                })?;
                Entry::Beat {
                    held,
                    unnamed: beat.unnamed,
                }
            }
            ClientMessage::Bye => return Ok(()),
            message => {
                let arrival = match &message {
                    ClientMessage::Ack { attempt, .. }
                    | ClientMessage::Decline { attempt, .. }
                    | ClientMessage::Report { attempt, .. }
                    | ClientMessage::Verdict { attempt, .. }
                    | ClientMessage::Settled { attempt, .. }
                    | ClientMessage::Abandon { attempt, .. } => {
                        Some(Arrival::new(handler, attempt_id(*attempt)?))
                    }
                    _ => None,
                };
                Entry::Message(message, arrival)
            }
        };
        if !inbox.push(entry, rx.taken()) {
            return Err(Error::Lost);
        }
    }
}

/// Where the messages of a connection come from.
enum Source<'s, 'a> {
    /// The connection itself, for as long as the control session is alive.
    Bulk(&'s mut Receiver, &'s dyn Fn() -> bool),
    Control(&'s Inbox<'a>),
}

impl<'a> Source<'_, 'a> {
    fn next(&mut self, wait: bool) -> Result<Taken<'a>> {
        let entry = |message| Taken::Entry(Entry::Message(message, None));
        match self {
            Source::Control(inbox) => Ok(inbox.take(wait)),
            Source::Bulk(rx, _) if !wait => Ok(rx.recv_ready()?.map_or(Taken::Empty, entry)),
            Source::Bulk(rx, alive) => loop {
                if let Some(message) = rx.recv_timeout(HEARTBEAT_DEADLINE)? {
                    return Ok(entry(message));
                }
                if !alive() {
                    return Err(Error::Lost);
                }
            },
        }
    }
}

/// Well below the worker's window (`MAX_UNACKED_LOG_FRAMES`), so a full window never waits for an acknowledgement that
/// is held back here.
const LOG_SYNC_FRAMES: usize = 64;

fn flush_log_acks(
    handler: &dyn SessionHandler,
    worker: WorkerId,
    tx: &Sender,
    unsynced: &mut Vec<(AttemptId, u64)>,
    frames: &mut usize,
) -> Result<()> {
    *frames = 0;
    for (attempt, through) in unsynced.drain(..) {
        if !handler.log_sync(worker, attempt, through) {
            return Err(Error::Internal("log store"));
        }
        tx.send(&ServerMessage::LogAck {
            attempt: *attempt.as_bytes(),
            through,
        })?;
    }
    Ok(())
}

/// One artifact this connection has begun. The grant is gone once a verdict answered it: what the worker had
/// already sent by then is dropped unanswered.
struct OpenArtifact {
    name: String,
    grant: Option<u64>,
}

/// What one connection is publishing. An artifact's frames all travel one connection, so what is still open when
/// it ends can never complete and is given up with it.
struct OpenArtifacts<'a> {
    handler: &'a dyn SessionHandler,
    worker: WorkerId,
    attempts: HashMap<AttemptId, OpenArtifact>,
}

impl OpenArtifacts<'_> {
    fn drop_attempt(&self, attempt: AttemptId, open: OpenArtifact) {
        if let Some(grant) = open.grant {
            self.handler.artifact_dropped(self.worker, attempt, grant);
        }
    }
}

impl Drop for OpenArtifacts<'_> {
    fn drop(&mut self) {
        for (attempt, open) in std::mem::take(&mut self.attempts) {
            self.drop_attempt(attempt, open);
        }
    }
}

/// A refused artifact is remembered until its worker begins another; an attempt that never does must not stay for
/// the life of the connection.
fn forget_refused(open: &mut HashMap<AttemptId, OpenArtifact>) {
    if open.len() >= MAX_LIST_ITEMS {
        open.retain(|_, artifact| artifact.grant.is_some());
    }
}

fn send_artifact_verdict(
    sender: &Sender,
    attempt: [u8; 16],
    name: String,
    code: ArtifactCode,
) -> Result<()> {
    sender.send(&ServerMessage::ArtifactVerdict {
        attempt,
        name,
        code: code.to_u8(),
    })
}

fn serve_connection(
    handler: &dyn SessionHandler,
    worker: WorkerId,
    mut source: Source<'_, '_>,
    profiled: &mut bool,
    capacity: Capacity,
    tx: &Sender,
) -> Result<()> {
    let control = matches!(source, Source::Control(_));
    let mut artifacts = OpenArtifacts {
        handler,
        worker,
        attempts: HashMap::new(),
    };
    let mut handoffs = Handoffs::new(tx.clone());
    let mut copies = Copies::new(tx.clone(), handler.cache_pace());
    let mut fetches = Fetches::new(tx.clone());
    let mut unsynced: Vec<(AttemptId, u64)> = Vec::new();
    let mut unsynced_frames = 0usize;
    loop {
        let entry = match source.next(unsynced.is_empty())? {
            Taken::Entry(entry) => entry,
            Taken::Empty => {
                flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                continue;
            }
            Taken::Ended => {
                return flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames);
            }
        };
        let (message, _arrival) = match entry {
            Entry::Message(message, arrival) => (message, arrival),
            Entry::Beat { held, unnamed } => {
                for chunk in handler.beat(worker, &held, unnamed).chunks(MAX_CANCEL_PUSH) {
                    cancel(tx, chunk)?;
                }
                continue;
            }
        };
        if !unsynced.is_empty() && !matches!(message, ClientMessage::Log { .. }) {
            flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
        }
        match message {
            // On the control connection the reader answers it.
            ClientMessage::Ping { .. } => {
                return Err(Error::Protocol("control message on bulk"));
            }
            ClientMessage::Ack { attempt, fence } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.acknowledged(worker, attempt, Fence(fence));
            }
            ClientMessage::RunnerAck { lease, accepted } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let lease = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                handler.runner_acked(worker, lease, accepted);
            }
            ClientMessage::RunnerEnded { lease } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let lease = RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))?;
                handler.runner_ended(worker, lease);
            }
            ClientMessage::RunnerHeld { leases } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if leases.len() > MAX_LIST_ITEMS {
                    return Err(Error::Protocol("runner list"));
                }
                let leases = leases
                    .into_iter()
                    .map(|lease| {
                        RunnerLeaseId::from_bytes(lease).map_err(|_| Error::Protocol("id"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                handler.runner_held(worker, &leases);
            }
            ClientMessage::Decline { attempt, fence } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.declined(worker, attempt, Fence(fence));
            }
            ClientMessage::Report {
                attempt,
                fence,
                event,
                summary,
            } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let summary = summary.filter(|s| s.len() <= MAX_SUMMARY_BYTES);
                handler.reported(worker, attempt, Fence(fence), event.to_event()?, summary);
            }
            ClientMessage::Verdict {
                attempt,
                fence,
                event,
                summary,
            } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let event = event.to_event()?;
                if !matches!(
                    event,
                    Event::Passed | Event::AllowedFailure | Event::Failed(_)
                ) {
                    return Err(Error::Protocol("a verdict that ends nothing"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let summary = summary.filter(|s| s.len() <= MAX_SUMMARY_BYTES);
                handler.verdict(worker, attempt, Fence(fence), event, summary);
            }
            ClientMessage::Settled {
                attempt,
                fence,
                settlement,
            } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.settled(worker, attempt, Fence(fence), settlement);
            }
            ClientMessage::NeedSpec { attempt } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.spec_requested(worker, id, tx.clone());
            }
            ClientMessage::Log {
                attempt,
                seq,
                step,
                stream,
                bytes,
            } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if bytes.len() > MAX_LOG_FRAME_BYTES {
                    return Err(Error::Protocol("log frame size"));
                }
                let stream = Stream::from_code(stream).ok_or(Error::Protocol("stream"))?;
                let frame = Frame {
                    seq,
                    step,
                    stream,
                    bytes,
                };
                match handler.log(worker, id, frame) {
                    LogVerdict::Stored(through) => {
                        match unsynced.iter_mut().find(|(a, _)| *a == id) {
                            Some((_, last)) => *last = through,
                            None => unsynced.push((id, through)),
                        }
                        unsynced_frames += 1;
                        if unsynced_frames >= LOG_SYNC_FRAMES {
                            flush_log_acks(
                                handler,
                                worker,
                                tx,
                                &mut unsynced,
                                &mut unsynced_frames,
                            )?;
                        }
                    }
                    LogVerdict::Acked(through) => {
                        flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                        tx.send(&ServerMessage::LogAck { attempt, through })?;
                    }
                    LogVerdict::Refused => {
                        flush_log_acks(handler, worker, tx, &mut unsynced, &mut unsynced_frames)?;
                        tx.send(&ServerMessage::LogRefused { attempt })?;
                    }
                    LogVerdict::Retry => return Err(Error::Internal("log store")),
                }
            }
            ClientMessage::LogEnd {
                attempt,
                last_seq,
                gaps,
            } => {
                if gaps.len() > MAX_GAPS {
                    return Err(Error::Protocol("gap list"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                match handler.log_end(worker, id, last_seq, &gaps) {
                    LogVerdict::Acked(_) => {
                        tx.send(&ServerMessage::LogEndAck { attempt })?;
                    }
                    LogVerdict::Refused => {
                        tx.send(&ServerMessage::LogRefused { attempt })?;
                    }
                    LogVerdict::Retry | LogVerdict::Stored(_) => {
                        return Err(Error::Internal("log store"));
                    }
                }
            }
            ClientMessage::Abandon { attempt, fence } => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                let attempt = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                handler.abandoned(worker, attempt, Fence(fence));
            }
            ClientMessage::ArtifactBegin { attempt, name } => {
                if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
                    return Err(Error::Protocol("artifact name"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.attempts.remove(&id) {
                    artifacts.drop_attempt(id, open);
                }
                match handler.artifact_begin(worker, id, &name) {
                    ArtifactReply::Grant(grant) => {
                        forget_refused(&mut artifacts.attempts);
                        artifacts.attempts.insert(
                            id,
                            OpenArtifact {
                                name: name.clone(),
                                grant: Some(grant),
                            },
                        );
                        tx.send(&ServerMessage::ArtifactGrant { attempt, name })?;
                    }
                    ArtifactReply::Verdict(code) => {
                        send_artifact_verdict(tx, attempt, name, code)?;
                    }
                }
            }
            ClientMessage::ArtifactFile {
                attempt,
                path,
                len,
                mode,
            } => {
                if path.is_empty()
                    || path.len() > MAX_ARTIFACT_PATH_BYTES
                    || len > MAX_ARTIFACT_BYTES
                {
                    return Err(Error::Protocol("artifact file"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.attempts.get_mut(&id)
                    && let Some(grant) = open.grant
                    && let Some(code) = handler.artifact_file(worker, id, grant, &path, len, mode)
                {
                    open.grant = None;
                    send_artifact_verdict(tx, attempt, open.name.clone(), code)?;
                }
            }
            ClientMessage::ArtifactData {
                attempt,
                seq,
                bytes,
            } => {
                if bytes.len() > MAX_ARTIFACT_CHUNK_BYTES {
                    return Err(Error::Protocol("artifact chunk"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                if let Some(open) = artifacts.attempts.get_mut(&id)
                    && let Some(grant) = open.grant
                    && let Some(code) = handler.artifact_data(worker, id, grant, seq, &bytes)
                {
                    open.grant = None;
                    send_artifact_verdict(tx, attempt, open.name.clone(), code)?;
                }
            }
            ClientMessage::ArtifactEnd { attempt, name } => {
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let code = match artifacts.attempts.get(&id) {
                    Some(open) if open.name == name => {
                        let grant = open.grant;
                        artifacts.attempts.remove(&id);
                        let Some(grant) = grant else { continue };
                        handler.artifact_end(worker, id, grant, &name)
                    }
                    _ => ArtifactCode::Stale,
                };
                send_artifact_verdict(tx, attempt, name, code)?;
            }
            ClientMessage::ArtifactAbsent {
                attempt,
                name,
                reason,
            } => {
                if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_BYTES {
                    return Err(Error::Protocol("artifact name"));
                }
                let id = AttemptId::from_bytes(attempt).map_err(|_| Error::Protocol("id"))?;
                let grant = match artifacts.attempts.remove(&id) {
                    Some(open) if open.name == name => {
                        if open.grant.is_none() {
                            continue;
                        }
                        open.grant
                    }
                    Some(open) => {
                        artifacts.drop_attempt(id, open);
                        None
                    }
                    None => None,
                };
                let code = handler.artifact_absent(worker, id, grant, &name, reason);
                send_artifact_verdict(tx, attempt, name, code)?;
            }
            ClientMessage::ArtifactOffer {
                attempt,
                name,
                entries,
                last,
            } => {
                let id = attempt_id(attempt)?;
                if let Some(what) = Offered::invalid(&entries, "") {
                    return Err(Error::Protocol(what));
                }
                let open = match artifacts.attempts.get_mut(&id) {
                    Some(open) if open.name == name => open,
                    _ => {
                        if last {
                            send_artifact_verdict(tx, attempt, name, ArtifactCode::Stale)?;
                        }
                        continue;
                    }
                };
                let Some(grant) = open.grant else { continue };
                match handler.artifact_offer(worker, id, grant, &name, &entries, last) {
                    ArtifactOfferReply::Verdict(code) => {
                        open.grant = None;
                        send_artifact_verdict(tx, attempt, name, code)?;
                    }
                    ArtifactOfferReply::Held(held) if last => {
                        tx.send(&ServerMessage::ArtifactHeld {
                            attempt,
                            name,
                            held,
                        })?;
                    }
                    // Only the batch that closes an offer is answered; earlier ones are acknowledged by silence.
                    ArtifactOfferReply::Held(_) => {}
                }
            }
            ClientMessage::Profile(profile) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if let Some(what) = profile.invalid() {
                    return Err(Error::Protocol(what));
                }
                handler.profiled(worker, &profile, capacity)?;
                *profiled = true;
            }
            ClientMessage::WindowsImage(image) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if !image.is_sound() {
                    return Err(Error::Protocol("windows image"));
                }
                handler.windows_image(worker, image);
            }
            ClientMessage::UpdateEnded(ended) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                if ended.reason.len() > sentinel_protocol::update::MAX_MESSAGE_BYTES {
                    return Err(Error::Protocol("update"));
                }
                handler.update_ended(worker, ended);
            }
            ClientMessage::Transport(stats) => {
                if !control {
                    return Err(Error::Protocol("control message on bulk"));
                }
                handler.transport(worker, &stats);
            }
            ClientMessage::BulkHello { .. } => {
                return Err(Error::Protocol(if control {
                    "bulk hello on control"
                } else {
                    "second bulk hello"
                }));
            }
            ClientMessage::CacheNeed(need) => {
                let id = attempt_id(need.attempt)?;
                match handler.cache_need(worker, &need) {
                    None => send_cache_refused(tx, need.attempt, Refusal::Denied)?,
                    Some(source) => fetches.start(id, need, source)?,
                }
            }
            ClientMessage::HandoffNeed {
                attempt,
                from,
                artifact,
            } => {
                let Some(attempt) = well_formed_attempt(&attempt) else {
                    continue;
                };
                if from.len() > sentinel_protocol::limits::MAX_NAME_BYTES
                    || artifact.len() > sentinel_protocol::limits::MAX_ARTIFACT_NAME_BYTES
                {
                    continue;
                }
                let plan = handler.handoff_need(worker, attempt, &from, &artifact);
                handoffs.start(attempt, plan)?;
            }
            ClientMessage::HandoffCredit { attempt, frames } => {
                if let Some(attempt) = well_formed_attempt(&attempt) {
                    handoffs.credit(attempt, frames);
                }
            }
            ClientMessage::CacheOffer(upload) => {
                let attempt = upload.attempt;
                let id = attempt_id(attempt)?;
                if !copies.room(id) {
                    send_cache_refused(tx, attempt, Refusal::Busy)?;
                    continue;
                }
                match handler.cache_offer(worker, &upload) {
                    None => send_cache_refused(tx, attempt, Refusal::Denied)?,
                    Some(root) => copies.start(id, &root, &upload, handler.cache_budget())?,
                }
            }
            ClientMessage::CachePush(push) => {
                if let Some(id) = well_formed_attempt(&push.attempt) {
                    copies.push(id, push)?;
                }
            }
            ClientMessage::CachePushEnd(end) => {
                if let Some(id) = well_formed_attempt(&end.attempt) {
                    copies.end(id, end.digest)?;
                }
            }
            ClientMessage::CacheCancel { attempt } => {
                let Some(id) = well_formed_attempt(&attempt) else {
                    continue;
                };
                fetches.cancel(id)?;
                copies.cancel(id)?;
            }
            ClientMessage::CacheTaken { attempt, frames } => {
                if let Some(id) = well_formed_attempt(&attempt) {
                    fetches.credit(id, frames);
                }
            }
            ClientMessage::Bye => return Ok(()),
            ClientMessage::Hello { .. } => return Err(Error::Protocol("second hello")),
        }
    }
}

fn well_formed_attempt(raw: &[u8; 16]) -> Option<AttemptId> {
    AttemptId::from_bytes(*raw).ok()
}

fn attempt_id(raw: [u8; 16]) -> Result<AttemptId> {
    AttemptId::from_bytes(raw).map_err(|_| Error::Protocol("id"))
}

pub(super) fn send_cache_refused(sender: &Sender, attempt: [u8; 16], code: Refusal) -> Result<()> {
    sender.send(&ServerMessage::CacheRefused(Refused {
        attempt,
        code: code.code(),
    }))
}

pub(super) fn ids(raw: &[[u8; 16]]) -> Result<Vec<AttemptId>> {
    raw.iter()
        .map(|b| AttemptId::from_bytes(*b).map_err(|_| Error::Protocol("id")))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        assert_matches,
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use sentinel_core::UnixMillis;
    use sentinel_protocol::{limits::MAX_CONTROL_MESSAGE_BYTES, negotiate::Hello};

    use super::*;
    use crate::session::{
        messages::Rejection,
        tests::{Raw, encoded, everyone, worker_hello},
    };

    #[derive(Default)]
    struct Counted {
        pings: AtomicUsize,
    }

    impl SessionHandler for Counted {
        fn ping(&self, _: WorkerId, _: &[AttemptId]) -> Result<Beat> {
            self.pings.fetch_add(1, Ordering::SeqCst);
            Ok(Beat {
                lease_until: UnixMillis(1),
                stop: Vec::new(),
                unnamed: Vec::new(),
            })
        }
        fn acknowledged(&self, _: WorkerId, _: AttemptId, _: Fence) {}
        fn declined(&self, _: WorkerId, _: AttemptId, _: Fence) {}
        fn reported(&self, _: WorkerId, _: AttemptId, _: Fence, _: Event, _: Option<Vec<u8>>) {}
        fn spec_requested(&self, _: WorkerId, _: AttemptId, _: Sender) {}
        fn log(&self, _: WorkerId, _: AttemptId, _: Frame) -> LogVerdict {
            LogVerdict::Refused
        }
        fn abandoned(&self, _: WorkerId, _: AttemptId, _: Fence) {}
    }

    struct AllAdmitted;

    impl Admission for AllAdmitted {
        fn admit(
            &self,
            _: &Digest,
            worker: WorkerId,
            hello: &Hello,
            _: Capacity,
        ) -> std::result::Result<Admitted, Rejection> {
            Ok(Admitted {
                worker,
                pool: sentinel_core::PoolId::new(),
                negotiated: sentinel_protocol::negotiate::negotiate(hello)
                    .map_err(Rejection::from)?,
            })
        }
    }

    /// One controller-side session served to a raw peer, and the error it ended on.
    fn controller_side() -> (Raw, Arc<Counted>, thread::JoinHandle<Result<()>>) {
        let identity = crate::identity::Identity::generate("boundary-controller").unwrap();
        let pin = identity.fingerprint();
        let server = crate::tls::server(identity, everyone()).unwrap();
        let client =
            crate::tls::client(crate::identity::Identity::generate("raw").unwrap(), pin).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let counted = Arc::new(Counted::default());
        let handler = Arc::clone(&counted);
        let served = thread::spawn(move || {
            let (socket, _) = listener.accept()?;
            match accept(socket, &server, &AllAdmitted)? {
                Accepted::Control(mut session) => session.serve(&*handler),
                Accepted::Bulk(_) => {
                    Err(Error::Protocol("a bulk hello where a control one belongs"))
                }
            }
        });
        (Raw::connect(addr, client), counted, served)
    }

    #[test]
    fn a_frame_length_outside_the_bound_ends_the_session_before_it_is_decoded() {
        for length in [0u32, MAX_CONTROL_MESSAGE_BYTES as u32 + 1] {
            let (mut raw, counted, served) = controller_side();
            raw.send(&worker_hello());
            // The body is a well-formed Ping: only the declared length is wrong.
            let ping = encoded(&ClientMessage::Ping {
                seq: 1,
                held: Vec::new(),
            })
            .unwrap();
            raw.frame(length, &ping);
            let ended = served.join().unwrap();
            assert_matches!(&ended, Err(Error::Protocol(what)) if *what == "frame length", "length {length}: {ended:?}");
            assert_eq!(
                counted.pings.load(Ordering::SeqCst),
                0,
                "length {length}: a frame past the bound reached the store"
            );
        }
    }

    #[test]
    fn a_second_hello_after_the_welcome_ends_the_session() {
        let (mut raw, _, served) = controller_side();
        raw.send(&worker_hello());
        raw.send(&worker_hello());
        let ended = served.join().unwrap();
        assert_matches!(&ended, Err(Error::Protocol(what)) if *what == "second hello");
    }

    #[test]
    fn a_held_list_past_the_bound_ends_the_session_and_the_bound_itself_is_served() {
        let (mut raw, counted, served) = controller_side();
        raw.send(&worker_hello());
        raw.send(&ClientMessage::Ping {
            seq: 1,
            held: (0..MAX_LIST_ITEMS)
                .map(|_| *AttemptId::new().as_bytes())
                .collect(),
        });
        raw.send(&ClientMessage::Ping {
            seq: 2,
            held: (0..=MAX_LIST_ITEMS)
                .map(|_| *AttemptId::new().as_bytes())
                .collect(),
        });
        let ended = served.join().unwrap();
        assert_matches!(&ended, Err(Error::Protocol(what)) if *what == "held list");
        assert_eq!(
            counted.pings.load(Ordering::SeqCst),
            1,
            "the bound itself is served and only the excess is refused"
        );
    }
}
