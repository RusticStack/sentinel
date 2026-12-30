//! What a worker has sent on its control connection and nobody has handled yet.
//!
//! One thread reads the connection and answers beats, another handles everything else in the order it came. So a beat never
//! waits for the disk behind an acknowledgement or a verdict, and a disk that stands still costs no job its lease.
//!
//! The queue is bounded in bytes. Each worker has [`RESERVED`] to itself; what it needs beyond that, up to [`MOST`], comes
//! out of a sum all workers share. Without room the reader waits, beats included, and so does the worker: nothing is
//! dropped. A worker that keeps to its windows does not come near that.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use sentinel_core::AttemptId;

use super::{messages::ClientMessage, serve::SessionHandler};

const RESERVED: usize = 256 << 10;
const MOST: usize = 8 << 20;
/// Of all workers together, beyond what each has to itself.
const SHARED: usize = 64 << 20;
/// What an entry costs beside the bytes of its message.
const ENTRY: usize = 128;
/// How often a reader without room looks whether other workers left some.
const SHARED_LOOK: Duration = Duration::from_millis(100);

/// From the arrival of a message about an attempt until it is handled, nobody may take the attempt for abandoned.
pub(super) struct Arrival<'a> {
    handler: &'a dyn SessionHandler,
    attempt: AttemptId,
}

impl<'a> Arrival<'a> {
    pub(super) fn new(handler: &'a dyn SessionHandler, attempt: AttemptId) -> Self {
        handler.arrived(attempt);
        Arrival { handler, attempt }
    }
}

impl Drop for Arrival<'_> {
    fn drop(&mut self) {
        self.handler.handled(self.attempt);
    }
}

pub(super) enum Entry<'a> {
    Message(ClientMessage, Option<Arrival<'a>>),
    /// What a beat leaves to do once it is answered.
    Beat {
        held: Vec<AttemptId>,
        unnamed: Vec<AttemptId>,
    },
}

#[expect(
    clippy::large_enum_variant,
    reason = "one at a time, on the stack of the thread that handles it"
)]
pub(super) enum Taken<'a> {
    Entry(Entry<'a>),
    /// Nothing is here now.
    Empty,
    /// Nothing is left, and nothing more will come.
    Ended,
}

#[derive(Default)]
struct State<'a> {
    entries: VecDeque<(Entry<'a>, usize)>,
    bytes: usize,
    beats: usize,
    /// The reader is done.
    ended: bool,
    /// The handler is done, and what still arrives is for nobody.
    abandoned: bool,
}

pub(super) struct Inbox<'a> {
    state: Mutex<State<'a>>,
    changed: Condvar,
    shared: Arc<AtomicUsize>,
}

const fn beyond(bytes: usize) -> usize {
    bytes.saturating_sub(RESERVED)
}

impl<'a> Inbox<'a> {
    pub(super) fn new(shared: Arc<AtomicUsize>) -> Self {
        Inbox {
            state: Mutex::default(),
            changed: Condvar::new(),
            shared,
        }
    }

    fn state(&self) -> MutexGuard<'_, State<'a>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Queues an entry of `bytes`, waiting for room. `false` once nobody handles anything any more.
    pub(super) fn push(&self, entry: Entry<'a>, bytes: usize) -> bool {
        let bytes = bytes + ENTRY;
        let mut state = self.state();
        loop {
            if state.abandoned {
                return false;
            }
            if self.has_room(&state, bytes) {
                break;
            }
            (state, _) = self
                .changed
                .wait_timeout(state, SHARED_LOOK)
                .unwrap_or_else(|p| p.into_inner());
        }
        state.bytes += bytes;
        state.beats += usize::from(matches!(entry, Entry::Beat { .. }));
        state.entries.push_back((entry, bytes));
        self.changed.notify_all();
        true
    }

    /// Takes the room out of the shared sum if there is any. One entry always fits into an empty queue.
    fn has_room(&self, state: &State<'_>, bytes: usize) -> bool {
        if state.entries.is_empty() {
            self.shared
                .fetch_add(beyond(state.bytes + bytes), Ordering::Relaxed);
            return true;
        }
        let total = state.bytes + bytes;
        let more = beyond(total) - beyond(state.bytes);
        total <= MOST
            && (more == 0
                || self
                    .shared
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |sum| {
                        (sum + more <= SHARED).then_some(sum + more)
                    })
                    .is_ok())
    }

    pub(super) fn take(&self, wait: bool) -> Taken<'a> {
        let mut state = self.state();
        loop {
            while let Some((entry, bytes)) = state.entries.pop_front() {
                let before = state.bytes;
                state.bytes -= bytes;
                self.shared
                    .fetch_sub(beyond(before) - beyond(state.bytes), Ordering::Relaxed);
                self.changed.notify_all();
                if let Entry::Beat { .. } = entry {
                    state.beats -= 1;
                    // A later beat says all this one does.
                    if state.beats > 0 {
                        continue;
                    }
                }
                return Taken::Entry(entry);
            }
            if state.ended {
                return Taken::Ended;
            }
            if !wait {
                return Taken::Empty;
            }
            state = self.changed.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// Nothing more arrives. What is here is still handled.
    pub(super) fn end(&self) {
        self.state().ended = true;
        self.changed.notify_all();
    }

    /// Nobody handles what is here.
    pub(super) fn abandon(&self) {
        let mut state = self.state();
        state.abandoned = true;
        self.shared
            .fetch_sub(beyond(state.bytes), Ordering::Relaxed);
        state.bytes = 0;
        state.beats = 0;
        let left = std::mem::take(&mut state.entries);
        drop(state);
        drop(left);
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::{thread, time::Instant};

    use super::*;

    fn beat(attempt: AttemptId) -> Entry<'static> {
        Entry::Beat {
            held: vec![attempt],
            unnamed: Vec::new(),
        }
    }

    fn message() -> Entry<'static> {
        Entry::Message(ClientMessage::Bye, None)
    }

    #[test]
    fn beats_that_wait_become_one_and_keep_their_place_behind_what_came_before() {
        let inbox = Inbox::new(Arc::default());
        let (one, two) = (AttemptId::new(), AttemptId::new());
        assert!(inbox.push(beat(one), 0));
        assert!(inbox.push(message(), 0));
        assert!(inbox.push(beat(two), 0));
        inbox.end();
        assert!(matches!(inbox.take(true), Taken::Entry(Entry::Message(..))));
        assert!(matches!(
            inbox.take(true),
            Taken::Entry(Entry::Beat { held, .. }) if held == [two]
        ));
        assert!(matches!(inbox.take(true), Taken::Ended));
    }

    #[test]
    fn a_worker_past_its_bound_waits_and_leaves_the_others_their_share() {
        let shared = Arc::new(AtomicUsize::new(0));
        let inbox = Inbox::new(Arc::clone(&shared));
        assert!(inbox.push(message(), MOST - 2 * ENTRY));
        thread::scope(|scope| {
            let pushed = scope.spawn(|| inbox.push(message(), 1));
            thread::sleep(Duration::from_millis(50));
            assert!(!pushed.is_finished());
            assert!(matches!(inbox.take(true), Taken::Entry(_)));
            assert!(pushed.join().unwrap());
        });
        assert_eq!(shared.load(Ordering::Relaxed), 0);

        // Nothing is left of the shared part, and a worker still has its own.
        shared.store(SHARED, Ordering::Relaxed);
        for _ in 0..4 {
            assert!(inbox.push(message(), RESERVED / 8));
        }
        inbox.abandon();
        assert_eq!(shared.load(Ordering::Relaxed), SHARED);
    }

    #[test]
    fn a_reader_that_waits_for_room_ends_with_its_handler() {
        let inbox = Inbox::new(Arc::default());
        assert!(inbox.push(message(), MOST));
        thread::scope(|scope| {
            let pushed = scope.spawn(|| inbox.push(message(), 1));
            thread::sleep(Duration::from_millis(20));
            let began = Instant::now();
            inbox.abandon();
            assert!(!pushed.join().unwrap());
            assert!(began.elapsed() < Duration::from_secs(5));
        });
        assert!(!inbox.push(message(), 1));
    }
}
