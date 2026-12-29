//! Handoffs as the controller streams them: a few at a time, each at the pace of its worker.

use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    thread,
    time::Duration,
};

use sentinel_core::AttemptId;

use super::{messages::ServerMessage, transport::Sender};
use crate::{Error, Result};

/// Opens one entry of a handoff artifact: the object store behind the producer's manifest.
pub type EntryOpener = Box<
    dyn Fn(&sentinel_protocol::handoff::Entry) -> std::io::Result<Box<dyn std::io::Read + Send>>
        + Send
        + Sync,
>;

/// What the controller streams for one handoff: the producer's manifest entries and the object store behind them.
pub struct HandoffPlan {
    pub entries: Vec<sentinel_protocol::handoff::Entry>,
    pub bytes: u64,
    /// A closed closure keeps the store alive for the thread that streams the entries.
    pub open: EntryOpener,
}

/// The handoff frames a worker holds room for: the controller sends this many before the first credit arrives, and
/// each half that was written to the workspace is granted again. At 48 KiB a frame it is 3 MiB, so a workspace that
/// stalls stops its own stream instead of losing it, and a round trip does not.
pub(super) const HANDOFF_WINDOW: u32 = 64;

/// Handoffs one connection streams at once; the rest wait their turn, so many jobs preparing together cost the
/// controller a bounded number of threads and none of them its artifact.
const MAX_HANDOFF_STREAMS: usize = 8;

/// How long a stream waits for its worker to make room before the thread is given to another.
const HANDOFF_STALL: Duration = Duration::from_secs(60);

/// The room a worker has left for what is streamed to it.
pub(super) struct Flow {
    credit: Mutex<Credit>,
    granted: Condvar,
}

struct Credit {
    frames: u32,
    ended: bool,
}

impl Flow {
    pub(super) fn new(frames: u32) -> Self {
        Self {
            credit: Mutex::new(Credit {
                frames,
                ended: false,
            }),
            granted: Condvar::new(),
        }
    }

    fn credit(&self) -> MutexGuard<'_, Credit> {
        self.credit.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// None ends the stream.
    pub(super) fn grant(&self, frames: u32) {
        let mut credit = self.credit();
        credit.frames = credit.frames.saturating_add(frames);
        credit.ended |= frames == 0;
        self.granted.notify_one();
    }

    /// Waits for room for one frame; `false` when the stream is over.
    pub(super) fn take(&self) -> bool {
        let (mut credit, _) = self
            .granted
            .wait_timeout_while(self.credit(), HANDOFF_STALL, |credit| {
                credit.frames == 0 && !credit.ended
            })
            .unwrap_or_else(|p| p.into_inner());
        if credit.ended || credit.frames == 0 {
            return false;
        }
        credit.frames -= 1;
        true
    }
}

type PlannedHandoff = std::result::Result<HandoffPlan, sentinel_protocol::handoff::Refusal>;

struct HandoffWork {
    attempt: AttemptId,
    flow: Arc<Flow>,
    plan: PlannedHandoff,
}

#[derive(Default)]
struct HandoffQueue {
    waiting: VecDeque<HandoffWork>,
    running: usize,
}

/// The handoffs one connection streams; they end with it.
pub(super) struct Handoffs {
    sender: Sender,
    live: HashMap<AttemptId, Arc<Flow>>,
    queue: Arc<Mutex<HandoffQueue>>,
}

impl Handoffs {
    pub(super) fn new(sender: Sender) -> Self {
        Self {
            sender,
            live: HashMap::new(),
            queue: Arc::default(),
        }
    }

    pub(super) fn start(&mut self, attempt: AttemptId, plan: PlannedHandoff) -> Result<()> {
        let flow = Arc::new(Flow::new(HANDOFF_WINDOW));
        self.live.retain(|_, flow| Arc::strong_count(flow) > 1);
        // An attempt takes one handoff at a time: asking for the next ends whatever is left of the last.
        if let Some(last) = self.live.insert(attempt, Arc::clone(&flow)) {
            last.grant(0);
        }
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        queue.waiting.retain(|work| work.attempt != attempt);
        if queue.waiting.len() == sentinel_protocol::limits::MAX_LIST_ITEMS {
            return Err(Error::Protocol(
                "handoffs for more attempts than a worker holds",
            ));
        }
        queue.waiting.push_back(HandoffWork {
            attempt,
            flow,
            plan,
        });
        if queue.running == MAX_HANDOFF_STREAMS {
            return Ok(());
        }
        let (sender, work) = (self.sender.clone(), Arc::clone(&self.queue));
        let spawned = thread::Builder::new()
            .name("sentinel-handoff-serve".into())
            .spawn(move || serve_handoffs(&sender, &work));
        if spawned.is_ok() {
            queue.running += 1;
        } else if queue.running == 0
            && let Some(work) = queue.waiting.pop_back()
        {
            drop(queue);
            refuse_handoff(
                &self.sender,
                work.attempt,
                sentinel_protocol::handoff::Refusal::Unavailable,
            );
        }
        Ok(())
    }

    pub(super) fn credit(&self, attempt: AttemptId, frames: u32) {
        if let Some(flow) = self.live.get(&attempt) {
            flow.grant(frames);
        }
    }
}

impl Drop for Handoffs {
    fn drop(&mut self) {
        self.queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .waiting
            .clear();
        for flow in self.live.values() {
            flow.grant(0);
        }
    }
}

fn serve_handoffs(sender: &Sender, queue: &Mutex<HandoffQueue>) {
    loop {
        let work = {
            let mut queue = queue.lock().unwrap_or_else(|p| p.into_inner());
            let Some(work) = queue.waiting.pop_front() else {
                queue.running -= 1;
                return;
            };
            work
        };
        if let Err(HandoffStop::Refused(refusal)) =
            stream_handoff(sender, work.attempt, &work.flow, work.plan)
        {
            refuse_handoff(sender, work.attempt, refusal);
        }
    }
}

fn refuse_handoff(
    sender: &Sender,
    attempt: AttemptId,
    refusal: sentinel_protocol::handoff::Refusal,
) {
    let _ = sender.send(&ServerMessage::Handoff {
        attempt: *attempt.as_bytes(),
        part: sentinel_protocol::handoff::Part::Refused(refusal.code()),
    });
}

enum HandoffStop {
    /// Said to the worker as the stream's last frame.
    Refused(sentinel_protocol::handoff::Refusal),
    Lost,
}

/// Streams one handoff artifact: its shape, then each entry with its bodies, then its end. Every bound is checked
/// before a byte moves, so a receiver never holds more than the publication itself may.
fn stream_handoff(
    sender: &Sender,
    attempt: AttemptId,
    flow: &Flow,
    plan: PlannedHandoff,
) -> std::result::Result<(), HandoffStop> {
    use sentinel_protocol::handoff::{self, Part, Refusal};
    const UNAVAILABLE: HandoffStop = HandoffStop::Refused(Refusal::Unavailable);
    let plan = plan.map_err(HandoffStop::Refused)?;
    if plan.entries.len() > handoff::MAX_ENTRIES
        || plan.bytes > handoff::MAX_BYTES
        || plan.entries.iter().any(|entry| !entry.well_formed())
    {
        return Err(UNAVAILABLE);
    }
    let send = |part: Part| {
        if !flow.take() {
            return Err(UNAVAILABLE);
        }
        sender
            .send(&ServerMessage::Handoff {
                attempt: *attempt.as_bytes(),
                part,
            })
            .map_err(|_| HandoffStop::Lost)
    };
    send(Part::Begin {
        entries: plan.entries.len() as u32,
        bytes: plan.bytes,
    })?;
    let mut manifest = blake3::Hasher::new();
    let mut buf = vec![0u8; handoff::CHUNK_BYTES];
    let mut bytes = 0u64;
    for entry in &plan.entries {
        manifest.update(&[entry.mode as u8]);
        manifest.update(entry.digest.as_slice());
        manifest.update(&entry.len.to_le_bytes());
        manifest.update(entry.path.as_bytes());
        send(Part::Entry(entry.clone()))?;
        let mut file = (plan.open)(entry).map_err(|_| UNAVAILABLE)?;
        let mut left = entry.len;
        let mut seq = 0u32;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            let read = match file.read(&mut buf[..take]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(0) | Err(_) => 0,
                Ok(read) => read,
            };
            if read == 0 {
                // The object is shorter than its manifest states: a damaged publication is never delivered as one.
                return Err(UNAVAILABLE);
            }
            seq += 1;
            left -= read as u64;
            bytes += read as u64;
            send(Part::Body {
                seq: seq - 1,
                last: left == 0,
                bytes: buf[..read].to_vec(),
            })?;
        }
        if entry.len == 0 {
            send(Part::Body {
                seq: 0,
                last: true,
                bytes: Vec::new(),
            })?;
        }
    }
    send(Part::End {
        entries: plan.entries.len() as u32,
        bytes,
        manifest: *manifest.finalize().as_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::session::tests::tls_ends;

    #[test]
    fn a_worker_that_keeps_asking_for_a_handoff_leaves_one_request_waiting() {
        let (_client, (server, _)) = tls_ends();
        let mut handoffs = Handoffs::new(server);
        // More entries than a window has room for, so every stream waits for a worker that never answers.
        let plan = || {
            Ok(HandoffPlan {
                entries: (0..2 * HANDOFF_WINDOW)
                    .map(|n| sentinel_protocol::handoff::Entry {
                        path: format!("f{n}"),
                        len: 0,
                        digest: [0; 32],
                        mode: 0o644,
                    })
                    .collect(),
                bytes: 0,
                open: Box::new(|_| Ok(Box::new(std::io::empty()))),
            })
        };
        for _ in 0..MAX_HANDOFF_STREAMS {
            handoffs.start(AttemptId::new(), plan()).unwrap();
        }
        let waiting = |handoffs: &Handoffs| handoffs.queue.lock().unwrap().waiting.len();
        let deadline = Instant::now() + Duration::from_secs(5);
        while waiting(&handoffs) > 0 {
            assert!(Instant::now() < deadline, "every stream has its work");
            thread::sleep(Duration::from_millis(5));
        }
        let again = AttemptId::new();
        for _ in 0..100 {
            handoffs.start(again, plan()).unwrap();
        }
        assert_eq!(waiting(&handoffs), 1);
        for _ in 1..sentinel_protocol::limits::MAX_LIST_ITEMS {
            handoffs.start(AttemptId::new(), plan()).unwrap();
        }
        assert!(handoffs.start(AttemptId::new(), plan()).is_err());
    }
}
