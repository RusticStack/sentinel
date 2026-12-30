//! Cache objects and handoffs as a worker's jobs ask for them over the link, and the answers on their way back.

use std::{
    collections::HashMap,
    io::Read,
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{self, Receiver as Channel, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use sentinel_cache::remote::{Chunk, End, Grant, Need, Refusal, Refused, Upload};
use sentinel_core::{AttemptId, Fence};
use serde::Serialize;

use super::{
    copies::COPY_WINDOW,
    handoff::HANDOFF_WINDOW,
    messages::{ClientMessage, MAX_CACHE_CHUNK_BYTES, PushRef},
    transport::Sender,
};
use crate::{Error, Result};

pub(super) enum CacheAnswer {
    Grant(Grant),
    Chunk(Chunk),
    Credit(u32),
    End,
    Refused(Refused),
}

/// One frame of a transfer the controller answers a worker with.
pub(super) trait Answer {
    /// The transfer's last frame.
    fn terminal(&self) -> bool;
}

impl Answer for CacheAnswer {
    fn terminal(&self) -> bool {
        matches!(self, Self::End | Self::Refused(_))
    }
}

impl Answer for sentinel_protocol::handoff::Part {
    fn terminal(&self) -> bool {
        matches!(self, Self::End { .. } | Self::Refused(_))
    }
}

/// The pieces of a cache a worker holds room for: the controller sends this many before the first credit arrives, and
/// each half that was written is granted again, so a disk slower than the line slows the transfer instead of ending it.
pub(super) const FETCH_WINDOW: u32 = 64;
/// The grant and the last frame come without credit.
const ANSWER_QUEUE: usize = FETCH_WINDOW as usize + 2;
/// A controller that takes copies gives credit many times a second, and the attempt's place on the worker waits for it.
const CREDIT_WAIT: Duration = Duration::from_secs(60);

/// How long a job that was canceled may go on waiting for the next piece of a cache.
const CANCEL_LOOK: Duration = Duration::from_millis(200);

/// The transfers in flight, one per attempt, each on the connection it was asked for on.
pub(super) struct Router<A>(Mutex<Transfers<A>>);

struct Transfers<A> {
    waiting: HashMap<AttemptId, Transfer<A>>,
    next: u64,
}

struct Transfer<A> {
    id: u64,
    via: Sender,
    /// Gone once the caller has left or fallen behind. The entry stays until the transfer's last frame, so none of
    /// its frames reaches the attempt's next transfer.
    answers: Option<mpsc::SyncSender<A>>,
}

impl<A> Default for Router<A> {
    fn default() -> Self {
        Self(Mutex::new(Transfers {
            waiting: HashMap::new(),
            next: 0,
        }))
    }
}

impl<A: Answer> Router<A> {
    fn transfers(&self) -> MutexGuard<'_, Transfers<A>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `None` while an earlier transfer of the attempt is still in flight.
    fn register(
        &self,
        attempt: AttemptId,
        via: &Sender,
        depth: usize,
    ) -> Option<(u64, Channel<A>)> {
        let mut transfers = self.transfers();
        if transfers.waiting.contains_key(&attempt) {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(depth);
        transfers.next += 1;
        let id = transfers.next;
        transfers.waiting.insert(
            attempt,
            Transfer {
                id,
                via: via.clone(),
                answers: Some(tx),
            },
        );
        Some((id, rx))
    }

    /// The caller of transfer `id` is done with it; `terminal` when it saw the last frame.
    fn finish(&self, attempt: AttemptId, id: u64, terminal: bool) {
        let mut transfers = self.transfers();
        match transfers.waiting.get_mut(&attempt) {
            Some(transfer) if transfer.id == id => transfer.answers = None,
            _ => return,
        }
        if terminal {
            transfers.waiting.remove(&attempt);
        }
    }

    pub(super) fn route(&self, attempt: AttemptId, answer: A) {
        let mut transfers = self.transfers();
        let Some(transfer) = transfers.waiting.get_mut(&attempt) else {
            return;
        };
        let terminal = answer.terminal();
        if let Some(answers) = &transfer.answers
            && answers.try_send(answer).is_err()
        {
            transfer.answers = None;
        }
        // The last frame, taken or not, ends the entry; a caller still reading keeps what is queued.
        if terminal {
            transfers.waiting.remove(&attempt);
        }
    }

    /// Ends the transfers of a connection that ended, every one when `via` is `None`: their callers stop waiting.
    pub(super) fn fail(&self, via: Option<&Sender>) {
        self.transfers()
            .waiting
            .retain(|_, t| via.is_some_and(|via| !Arc::ptr_eq(&t.via.0, &via.0)));
    }
}

pub struct LinkRemote {
    pub(super) control: Sender,
    pub(super) bulk: Mutex<BulkSlot>,
    pub(super) fences: Mutex<HashMap<AttemptId, Fence>>,
    pub(super) router: Router<CacheAnswer>,
    pub(super) handoffs: Router<sentinel_protocol::handoff::Part>,
    pub(super) artifacts: Mutex<Pins>,
    /// Whether the controller gives credit for copies of caches. One that does not gets none.
    pub(super) copies: bool,
    /// Whether the controller waits for credit while it sends a cache.
    pub(super) credits: bool,
}

/// The connection each artifact in flight was begun on. The controller keeps an artifact's state with its
/// connection, so every frame of it takes that one; when it ends, the artifact ends with it.
#[derive(Default)]
pub(super) struct Pins {
    open: HashMap<AttemptId, Pin>,
    next: u64,
}

struct Pin {
    id: u64,
    name: String,
    via: Sender,
}

#[derive(Default)]
pub(super) struct BulkSlot {
    pub(super) sender: Option<Sender>,
    route: Route,
    done: (u64, u64),
}

impl BulkSlot {
    fn retire(&mut self) -> bool {
        let Some(sender) = self.sender.take() else {
            return false;
        };
        let (out, in_) = sender.bytes();
        self.done.0 += out;
        self.done.1 += in_;
        true
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub attached: u64,
    pub detached: u64,
}

impl LinkRemote {
    pub(super) fn set_fence(&self, attempt: AttemptId, fence: Fence) {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(attempt, fence);
    }

    pub(super) fn has_fence(&self, attempt: AttemptId, fence: Fence) -> bool {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&attempt)
            .copied()
            == Some(fence)
    }

    pub(super) fn forget_fence(&self, attempt: AttemptId) {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&attempt);
    }

    pub(super) fn retain_fences(&self, held: &[AttemptId]) {
        self.fences
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|attempt, _| held.contains(attempt));
    }

    pub(super) fn send(&self, message: &impl Serialize) -> Result<Route> {
        let (bulk, route) = {
            let slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
            (slot.sender.clone(), slot.route)
        };
        match bulk {
            Some(bulk) => bulk.send(message)?,
            None => self.control.send(message)?,
        }
        Ok(route)
    }

    pub(super) fn route(&self) -> Route {
        self.bulk.lock().unwrap_or_else(|p| p.into_inner()).route
    }

    /// The connection a transfer that starts now belongs to.
    fn carrier(&self) -> Sender {
        let slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        slot.sender.as_ref().unwrap_or(&self.control).clone()
    }

    fn pins(&self) -> MutexGuard<'_, Pins> {
        self.artifacts.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sends the first frame of an artifact, on the connection the rest of it will take.
    pub(super) fn begin_artifact(
        &self,
        attempt: AttemptId,
        name: &str,
        message: &ClientMessage,
    ) -> Result<()> {
        let via = self.carrier();
        {
            let mut pins = self.pins();
            pins.next += 1;
            let pin = Pin {
                id: pins.next,
                name: name.to_owned(),
                via: via.clone(),
            };
            pins.open.insert(attempt, pin);
        }
        via.send(message)
    }

    pub(super) fn send_artifact(&self, attempt: AttemptId, message: &ClientMessage) -> Result<()> {
        let via = self.pins().open.get(&attempt).map(|pin| pin.via.clone());
        via.ok_or(Error::Lost)?.send(message)
    }

    /// The pin of this very artifact: the attempt may already be sending its next one.
    pub(super) fn pinned(&self, attempt: AttemptId, name: &str) -> Option<u64> {
        let pins = self.pins();
        let pin = pins.open.get(&attempt).filter(|pin| pin.name == name)?;
        Some(pin.id)
    }

    pub(super) fn unpin(&self, attempt: AttemptId, id: u64) {
        let mut pins = self.pins();
        if pins.open.get(&attempt).is_some_and(|pin| pin.id == id) {
            pins.open.remove(&attempt);
        }
    }

    /// The artifacts that were travelling a connection that ended.
    pub(super) fn stranded(&self, via: &Sender) -> Vec<(AttemptId, String)> {
        self.pins()
            .open
            .extract_if(|_, pin| Arc::ptr_eq(&pin.via.0, &via.0))
            .map(|(attempt, pin)| (attempt, pin.name))
            .collect()
    }

    pub(super) fn attach_bulk(&self, bulk: Sender) {
        let mut slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        slot.retire();
        slot.sender = Some(bulk);
        slot.route.attached += 1;
    }

    pub(super) fn detach_bulk(&self) {
        let mut slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        if slot.retire() {
            slot.route.detached += 1;
        }
    }

    pub(super) fn bulk_bytes(&self) -> (u64, u64) {
        let slot = self.bulk.lock().unwrap_or_else(|p| p.into_inner());
        let (out, in_) = slot.sender.as_ref().map_or((0, 0), Sender::bytes);
        (slot.done.0 + out, slot.done.1 + in_)
    }

    pub(super) fn answer(&self, attempt: AttemptId, answer: CacheAnswer) {
        self.router.route(attempt, answer);
    }
}

/// Where a handoff artifact's verified entries are written as the controller streams them. The consumer's worker
/// writes them straight into the job's workspace, verifying each entry against the digest the publication recorded.
pub trait HandoffSink {
    /// The artifact's shape: how many entries and how many bytes follow.
    fn begin(&mut self, entries: u32, bytes: u64) -> bool;
    fn entry(&mut self, entry: &sentinel_protocol::handoff::Entry) -> bool;
    /// Every entry has at least one, an empty file an empty one.
    fn body(&mut self, seq: u32, bytes: &[u8]) -> bool;
    /// The artifact is complete and every entry verified.
    fn end(&mut self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffError {
    /// The controller refused it, with the reason the consuming job's failure names.
    Refused(sentinel_protocol::handoff::Refusal),
    /// The stream stopped before the artifact was complete.
    Aborted,
    /// The sink refused what the stream held: a past-bound entry, a digest that did not match, a write that failed.
    Sink,
}

impl HandoffError {
    /// Why a consuming job's preparation failed, naming nothing the artifact held.
    pub fn reason(self) -> &'static str {
        match self {
            HandoffError::Refused(refusal) => refusal.reason(),
            HandoffError::Aborted => "the controller stopped before the artifact was complete",
            HandoffError::Sink => "the artifact could not be written or did not verify",
        }
    }
}

impl LinkRemote {
    /// Fetches one handoff artifact from the controller, bounded by `deadline`, writing its verified entries
    /// through `sink`. One at a time per attempt: a job's handoffs are taken in declaration order.
    pub fn fetch_handoff(
        &self,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
    ) -> std::result::Result<(), HandoffError> {
        let via = self.carrier();
        // One past the window: a refusal is sent without credit.
        let (id, frames) = self
            .handoffs
            .register(attempt, &via, HANDOFF_WINDOW as usize + 1)
            .ok_or(HandoffError::Aborted)?;
        let mut terminal = false;
        let outcome = via
            .send(&ClientMessage::HandoffNeed {
                attempt: *attempt.as_bytes(),
                from: from.to_owned(),
                artifact: artifact.to_owned(),
            })
            .map_err(|_| HandoffError::Aborted)
            .and_then(|()| {
                self.receive_handoff(attempt, &via, &frames, deadline, sink, &mut terminal)
            });
        if !terminal {
            self.credit(&via, attempt, 0);
        }
        self.handoffs.finish(attempt, id, terminal);
        outcome
    }

    /// Tells the controller of room for `frames` more, or with none that the stream is over.
    fn credit(&self, via: &Sender, attempt: AttemptId, frames: u32) {
        let _ = via.send(&ClientMessage::HandoffCredit {
            attempt: *attempt.as_bytes(),
            frames,
        });
    }

    fn receive_handoff(
        &self,
        attempt: AttemptId,
        via: &Sender,
        frames: &Channel<sentinel_protocol::handoff::Part>,
        deadline: Instant,
        sink: &mut dyn HandoffSink,
        terminal: &mut bool,
    ) -> std::result::Result<(), HandoffError> {
        let mut taken = 0;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err(HandoffError::Aborted);
            }
            let part = frames
                .recv_timeout(wait)
                .map_err(|_| HandoffError::Aborted)?;
            *terminal = part.terminal();
            match part {
                sentinel_protocol::handoff::Part::Begin { entries, bytes } => {
                    if !sink.begin(entries, bytes) {
                        return Err(HandoffError::Sink);
                    }
                }
                sentinel_protocol::handoff::Part::Entry(entry) => {
                    if !sink.entry(&entry) {
                        return Err(HandoffError::Sink);
                    }
                }
                sentinel_protocol::handoff::Part::Body { seq, bytes, .. } => {
                    if !sink.body(seq, &bytes) {
                        return Err(HandoffError::Sink);
                    }
                }
                sentinel_protocol::handoff::Part::End { .. } => {
                    return match sink.end() {
                        true => Ok(()),
                        false => Err(HandoffError::Sink),
                    };
                }
                sentinel_protocol::handoff::Part::Refused(code) => {
                    return match sentinel_protocol::handoff::Refusal::from_code(code) {
                        Some(refusal) => Err(HandoffError::Refused(refusal)),
                        None => Err(HandoffError::Aborted),
                    };
                }
            }
            taken += 1;
            if taken == HANDOFF_WINDOW / 2 {
                self.credit(via, attempt, taken);
                taken = 0;
            }
        }
    }
}

impl sentinel_cache::remote::Remote for LinkRemote {
    fn fetch(
        &self,
        need: &Need,
        deadline: Instant,
        sink: &mut dyn sentinel_cache::remote::Sink,
    ) -> std::result::Result<(), Refusal> {
        let attempt = AttemptId::from_bytes(need.attempt).map_err(|_| Refusal::Denied)?;
        // A cache that was given up is in the way of the job's next one until the controller's last word about it.
        let (mut claim, answers) = loop {
            match Claim::register(self, attempt) {
                Err(Refusal::Busy) if Instant::now() < deadline && !sink.canceled() => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                claimed => break claimed?,
            }
        };
        claim
            .via
            .send(&ClientMessage::CacheNeed(need.clone()))
            .map_err(|_| Refusal::Aborted)?;
        let mut planned = false;
        let mut taken = 0;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() || sink.canceled() {
                return Err(Refusal::Aborted);
            }
            match answers.recv_timeout(wait.min(CANCEL_LOOK)) {
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(Refusal::Aborted),
                Ok(CacheAnswer::Refused(refused)) => {
                    claim.terminal = true;
                    return Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied));
                }
                Ok(CacheAnswer::Grant(grant)) => {
                    if planned {
                        return Err(Refusal::Store);
                    }
                    planned = true;
                    sink.plan(&grant)?;
                }
                Ok(CacheAnswer::Credit(_)) => return Err(Refusal::Store),
                Ok(CacheAnswer::Chunk(chunk)) => {
                    if !planned {
                        return Err(Refusal::Store);
                    }
                    sink.chunk(&chunk)?;
                    taken += 1;
                    if self.credits && taken == FETCH_WINDOW / 2 {
                        let credit = ClientMessage::CacheTaken {
                            attempt: need.attempt,
                            frames: taken,
                        };
                        claim.via.send(&credit).map_err(|_| Refusal::Aborted)?;
                        taken = 0;
                    }
                }
                Ok(CacheAnswer::End) => {
                    claim.terminal = true;
                    return if planned { Ok(()) } else { Err(Refusal::Store) };
                }
            }
        }
    }

    fn offer(
        &self,
        upload: &Upload,
        deadline: Instant,
        source: &mut dyn Read,
    ) -> std::result::Result<[u8; 32], Refusal> {
        let attempt = AttemptId::from_bytes(upload.attempt).map_err(|_| Refusal::Denied)?;
        if !self.copies {
            return Err(Refusal::Denied);
        }
        let (mut claim, answers) = Claim::register(self, attempt)?;
        claim
            .via
            .send(&ClientMessage::CacheOffer(upload.clone()))
            .map_err(|_| Refusal::Aborted)?;
        match wait_answer(&answers, deadline)? {
            CacheAnswer::Refused(refused) => {
                claim.terminal = true;
                return Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied));
            }
            CacheAnswer::Grant(_) => {}
            CacheAnswer::End | CacheAnswer::Credit(_) | CacheAnswer::Chunk(_) => {
                return Err(Refusal::Store);
            }
        }
        let mut credit = COPY_WINDOW;
        let mut buffer = vec![0u8; MAX_CACHE_CHUNK_BYTES];
        let mut sent = 0u64;
        let mut hasher = blake3::Hasher::new();
        loop {
            if Instant::now() >= deadline {
                return Err(Refusal::Aborted);
            }
            // Credit counts frames, so none goes out half empty.
            let mut filled = 0;
            while filled < buffer.len() {
                match source.read(&mut buffer[filled..]) {
                    Ok(0) => break,
                    Ok(read) => filled += read,
                    Err(_) => return Err(Refusal::Aborted),
                }
            }
            if filled == 0 {
                break;
            }
            while credit == 0 {
                match wait_answer(&answers, deadline.min(Instant::now() + CREDIT_WAIT))? {
                    CacheAnswer::Credit(frames) => credit = frames,
                    CacheAnswer::Refused(refused) => {
                        claim.terminal = true;
                        return Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied));
                    }
                    _ => return Err(Refusal::Store),
                }
            }
            credit -= 1;
            let piece = &buffer[..filled];
            hasher.update(piece);
            claim
                .via
                .send(&PushRef {
                    attempt: &upload.attempt,
                    offset: sent,
                    bytes: piece,
                })
                .map_err(|_| Refusal::Aborted)?;
            sent += piece.len() as u64;
            if sent > upload.total {
                return Err(Refusal::Aborted);
            }
        }
        if sent != upload.total {
            return Err(Refusal::Aborted);
        }
        let digest = *hasher.finalize().as_bytes();
        claim
            .via
            .send(&ClientMessage::CachePushEnd(End {
                attempt: upload.attempt,
                digest,
            }))
            .map_err(|_| Refusal::Aborted)?;
        let answer = loop {
            match wait_answer(&answers, deadline)? {
                CacheAnswer::Credit(_) => {}
                answer => break answer,
            }
        };
        claim.terminal = answer.terminal();
        match answer {
            CacheAnswer::End => Ok(digest),
            CacheAnswer::Refused(refused) => {
                Err(Refusal::from_code(refused.code).unwrap_or(Refusal::Denied))
            }
            CacheAnswer::Grant(_) | CacheAnswer::Credit(_) | CacheAnswer::Chunk(_) => {
                Err(Refusal::Store)
            }
        }
    }
}

fn wait_answer(
    answers: &Channel<CacheAnswer>,
    deadline: Instant,
) -> std::result::Result<CacheAnswer, Refusal> {
    let wait = deadline.saturating_duration_since(Instant::now());
    if wait.is_zero() {
        return Err(Refusal::Aborted);
    }
    match answers.recv_timeout(wait) {
        Ok(answer) => Ok(answer),
        Err(_) => Err(Refusal::Aborted),
    }
}

/// One cache transfer, on the connection it was asked for on: the controller knows it only there.
struct Claim<'a> {
    remote: &'a LinkRemote,
    attempt: AttemptId,
    id: u64,
    via: Sender,
    terminal: bool,
}

impl<'a> Claim<'a> {
    fn register(
        remote: &'a LinkRemote,
        attempt: AttemptId,
    ) -> std::result::Result<(Claim<'a>, Channel<CacheAnswer>), Refusal> {
        let via = remote.carrier();
        let (id, answers) = remote
            .router
            .register(attempt, &via, ANSWER_QUEUE)
            .ok_or(Refusal::Busy)?;
        let claim = Claim {
            remote,
            attempt,
            id,
            via,
            terminal: false,
        };
        Ok((claim, answers))
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if !self.terminal {
            let _ = self.via.send(&ClientMessage::CacheCancel {
                attempt: *self.attempt.as_bytes(),
            });
        }
        self.remote
            .router
            .finish(self.attempt, self.id, self.terminal);
    }
}

#[cfg(test)]
mod tests {
    use sentinel_cache::remote::Remote;

    use super::*;
    use crate::session::tests::tls_pair;

    fn over(control: Sender) -> LinkRemote {
        LinkRemote {
            control,
            bulk: Mutex::new(BulkSlot::default()),
            fences: Mutex::new(HashMap::new()),
            router: Router::default(),
            handoffs: Router::default(),
            artifacts: Mutex::default(),
            copies: true,
            credits: true,
        }
    }

    #[test]
    fn a_canceled_job_does_not_wait_for_the_next_piece_of_a_cache() {
        struct Canceled(Instant);
        impl sentinel_cache::remote::Sink for Canceled {
            fn plan(&mut self, _: &Grant) -> std::result::Result<(), Refusal> {
                Ok(())
            }
            fn chunk(&mut self, _: &Chunk) -> std::result::Result<(), Refusal> {
                Ok(())
            }
            fn canceled(&self) -> bool {
                Instant::now() >= self.0
            }
        }
        // The other end takes the question and never answers.
        let (control, _peer) = tls_pair();
        let need = Need {
            attempt: *AttemptId::new().as_bytes(),
            tenant: [1; 16],
            repo: [1; 16],
            class: 0,
            trust: 0,
            os: 0,
            arch: 0,
            toolchain: [0; 32],
            name: "deps".into(),
            key: "k".into(),
            offset: 0,
            have: [0; 32],
        };
        let began = Instant::now();
        let mut sink = Canceled(began + Duration::from_millis(100));
        let fetched = over(control).fetch(&need, began + Duration::from_secs(30), &mut sink);
        assert_eq!(fetched, Err(Refusal::Aborted));
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_log_line_never_waits_behind_a_megabyte_of_a_copy() {
        let (control, mut peer) = tls_pair();
        let remote = over(control);
        let attempt = AttemptId::new();
        let upload = Upload {
            attempt: *attempt.as_bytes(),
            tenant: [1; 16],
            repo: [1; 16],
            class: 0,
            trust: 0,
            os: sentinel_cache::remote::OS_LINUX,
            arch: sentinel_cache::remote::ARCH_X86_64,
            toolchain: [0; 32],
            name: "deps".into(),
            key: "key".into(),
            total: 8 << 20,
        };
        std::thread::scope(|scope| {
            let copy = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(60);
                remote.offer(&upload, deadline, &mut std::io::repeat(7))
            });
            let ClientMessage::CacheOffer(_) = peer.recv(Duration::from_secs(10)).unwrap() else {
                panic!("no offer");
            };
            remote.router.route(
                attempt,
                CacheAnswer::Grant(sentinel_cache::remote::Grant {
                    attempt: upload.attempt,
                    total: upload.total,
                    offset: 0,
                    prefix: [0; 32],
                    digest: [0; 32],
                }),
            );
            let mut ahead = 0;
            while let Ok(ClientMessage::CachePush(push)) = peer.recv(Duration::from_millis(500)) {
                ahead += push.bytes.len();
            }
            assert!((1..1 << 20).contains(&ahead), "{ahead} bytes");
            remote.router.fail(None);
            copy.join().unwrap().unwrap_err();
        });
    }

    #[test]
    fn transport_bytes_count_every_bulk_connection_of_the_session() {
        let (control, _control_peer) = tls_pair();
        let remote = over(control);
        let cancel = ClientMessage::CacheCancel { attempt: [3; 16] };
        let (first, _first_peer) = tls_pair();
        remote.attach_bulk(first.clone());
        remote.send(&cancel).unwrap();
        remote.send(&cancel).unwrap();
        let first_out = first.bytes().0;
        assert!(first_out > 0);
        assert_eq!(remote.bulk_bytes().0, first_out);
        assert_eq!(remote.control.bytes().0, 0, "bulk-class sends went bulk");
        remote.detach_bulk();
        remote.send(&cancel).unwrap();
        assert_eq!(remote.bulk_bytes().0, first_out);
        let (second, _second_peer) = tls_pair();
        remote.attach_bulk(second.clone());
        remote.send(&cancel).unwrap();
        let second_out = second.bytes().0;
        assert!(second_out > 0);
        assert_eq!(remote.bulk_bytes().0, first_out + second_out);
    }
}
