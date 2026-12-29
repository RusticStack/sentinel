//! The controller's end of the copies of caches workers send. Each is written by a thread of its own at the pace of the
//! store, and the worker sends no more than it is given credit for, so the connection stays free for logs.

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver as Queue, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
    time::Duration,
};

use sentinel_cache::remote::{End, Pace, Push, Receiving, Refusal, Upload};
use sentinel_core::AttemptId;

use super::{
    messages::ServerMessage,
    serve::{MAX_CACHE_TRANSFERS, send_cache_refused},
    transport::Sender,
};
use crate::{Error, Result};

/// The frames a worker may send ahead of the credit it was given.
pub(super) const COPY_WINDOW: u32 = 64;
/// How many frames become one write to the disk, which is also what is written without a pause.
const WRITE_FRAMES: u32 = COPY_WINDOW / 4;
const IDLE: Duration = Duration::from_secs(60);

enum Piece {
    Data(Push),
    End([u8; 32]),
    Cancel,
}

struct Copy {
    pieces: SyncSender<Piece>,
    /// Set before the last answer is sent, after which the attempt may offer its next cache.
    over: Arc<AtomicBool>,
}

pub(super) struct Copies {
    sender: Sender,
    pace: Arc<Pace>,
    open: HashMap<AttemptId, Copy>,
}

impl Copies {
    pub(super) fn new(sender: Sender, pace: Arc<Pace>) -> Copies {
        Copies {
            sender,
            pace,
            open: HashMap::new(),
        }
    }

    /// Whether the attempt may send a copy now.
    pub(super) fn room(&mut self, attempt: AttemptId) -> bool {
        self.open
            .retain(|_, copy| !copy.over.load(Ordering::Acquire));
        !self.open.contains_key(&attempt) && self.open.len() < MAX_CACHE_TRANSFERS
    }

    pub(super) fn start(
        &mut self,
        attempt: AttemptId,
        root: &Path,
        upload: &Upload,
        budget: u64,
    ) -> Result<()> {
        let raw = upload.attempt;
        let receiving = match Receiving::begin(root, upload, budget) {
            Ok(receiving) => receiving,
            Err(code) => return send_cache_refused(&self.sender, raw, code),
        };
        // One more for the end or the cancellation, which need no credit.
        let (pieces, queue) = sync_channel(COPY_WINDOW as usize + 1);
        let over = Arc::new(AtomicBool::new(false));
        let writer = Writer {
            attempt: raw,
            sender: self.sender.clone(),
            pace: Arc::clone(&self.pace),
            over: Arc::clone(&over),
        };
        let grant = receiving.grant(upload);
        let spawned = thread::Builder::new()
            .name("sentinel-cache-store".into())
            .spawn(move || writer.run(receiving, &queue));
        if spawned.is_err() {
            return send_cache_refused(&self.sender, raw, Refusal::Store);
        }
        self.open.insert(attempt, Copy { pieces, over });
        self.sender.send(&ServerMessage::CacheGrant(grant))
    }

    pub(super) fn push(&mut self, attempt: AttemptId, push: Push) -> Result<()> {
        self.pass(attempt, Piece::Data(push))
    }

    pub(super) fn end(&mut self, attempt: AttemptId, digest: [u8; 32]) -> Result<()> {
        self.pass(attempt, Piece::End(digest))
    }

    pub(super) fn cancel(&mut self, attempt: AttemptId) -> Result<()> {
        self.pass(attempt, Piece::Cancel)
    }

    /// What comes for a copy that is over was sent before its worker had the answer.
    fn pass(&mut self, attempt: AttemptId, piece: Piece) -> Result<()> {
        match self
            .open
            .get(&attempt)
            .map(|copy| copy.pieces.try_send(piece))
        {
            Some(Err(std::sync::mpsc::TrySendError::Full(_))) => {
                Err(Error::Protocol("cache copy past its credit"))
            }
            _ => Ok(()),
        }
    }
}

struct Writer {
    attempt: [u8; 16],
    sender: Sender,
    pace: Arc<Pace>,
    over: Arc<AtomicBool>,
}

impl Writer {
    fn run(self, receiving: Receiving, queue: &Queue<Piece>) {
        let stored = self.store(receiving, queue);
        self.over.store(true, Ordering::Release);
        let _ = match stored {
            Ok(digest) => self.sender.send(&ServerMessage::CacheEnd(End {
                attempt: self.attempt,
                digest,
            })),
            Err(code) => send_cache_refused(&self.sender, self.attempt, code),
        };
    }

    /// Whatever it returns, the lock on the entry is free again.
    fn store(
        &self,
        mut receiving: Receiving,
        queue: &Queue<Piece>,
    ) -> std::result::Result<[u8; 32], Refusal> {
        let (mut frames, mut bytes) = (0, 0);
        loop {
            match queue.recv_timeout(IDLE) {
                Ok(Piece::Data(push)) => {
                    receiving.push(push.offset, &push.bytes)?;
                    frames += 1;
                    bytes += push.bytes.len() as u64;
                }
                Ok(Piece::End(digest)) => return receiving.end(digest).map(|()| digest),
                Ok(Piece::Cancel)
                | Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    return Err(Refusal::Aborted);
                }
            }
            if frames == WRITE_FRAMES {
                receiving.write_back();
                self.pace.wait(bytes);
                self.sender
                    .send(&ServerMessage::CacheCredit {
                        attempt: self.attempt,
                        frames,
                    })
                    .map_err(|_| Refusal::Aborted)?;
                (frames, bytes) = (0, 0);
            }
        }
    }
}
