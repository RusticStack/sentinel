//! Reports the store could not take yet: they wait in order, protect their attempt, and are tried again.

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    sync::{Arc, Mutex, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Event, Fence, JobId, RunId, UnixMillis, WorkerId};
use sentinel_store::dispatch;

use super::Inner;

#[derive(Clone)]
pub(super) enum Deferred {
    Ack,
    Decline,
    Report {
        event: Event,
        summary: Option<Arc<Vec<u8>>>,
    },
    Verdict {
        event: Event,
        summary: Option<Arc<Vec<u8>>>,
    },
    Settled {
        settlement: Option<Arc<Vec<u8>>>,
    },
}

impl Deferred {
    /// Whether this is the same message again, not the next one of the attempt: a resend of a verdict the queue
    /// already holds adds nothing, while the phase after it has to wait its turn behind it.
    fn same(&self, other: &Deferred) -> bool {
        match (self, other) {
            (Deferred::Ack, Deferred::Ack) | (Deferred::Decline, Deferred::Decline) => true,
            (Deferred::Report { event: mine, .. }, Deferred::Report { event: theirs, .. }) => {
                mine == theirs
            }
            (Deferred::Verdict { .. }, Deferred::Verdict { .. })
            | (Deferred::Settled { .. }, Deferred::Settled { .. }) => true,
            _ => false,
        }
    }
}

#[derive(Clone)]
struct DeferredMessage {
    id: u64,
    worker: WorkerId,
    attempt: AttemptId,
    fence: Fence,
    what: Deferred,
    since: Instant,
}

#[derive(Default)]
pub(super) struct DeferredQueue {
    items: VecDeque<DeferredMessage>,
    /// How many messages of an attempt have arrived and are not handled yet.
    arriving: HashMap<AttemptId, u32>,
}

impl DeferredQueue {
    fn holds(&self, attempt: AttemptId) -> bool {
        self.items.iter().any(|m| m.attempt == attempt)
    }

    fn push(&mut self, message: DeferredMessage) -> bool {
        let own = self.items.iter().filter(|m| m.worker == message.worker);
        if self.items.len() >= MAX_DEFERRED || own.count() >= MAX_DEFERRED_OF_ONE {
            return false;
        }
        self.items.push_back(message);
        true
    }

    fn head(&self) -> Option<DeferredMessage> {
        self.items.front().cloned()
    }

    fn settle(&mut self, id: u64) {
        if self.items.front().is_some_and(|m| m.id == id) {
            self.items.pop_front();
        }
    }

    fn waiting(&self, attempt: AttemptId, what: &Deferred) -> bool {
        self.items
            .iter()
            .any(|m| m.attempt == attempt && m.what.same(what))
    }

    fn attempts(&self) -> HashSet<AttemptId> {
        let items = self.items.iter().map(|m| m.attempt);
        items.chain(self.arriving.keys().copied()).collect()
    }

    pub(super) fn arrived(&mut self, attempt: AttemptId) {
        *self.arriving.entry(attempt).or_insert(0) += 1;
    }

    pub(super) fn handled(&mut self, attempt: AttemptId) {
        if let Entry::Occupied(mut left) = self.arriving.entry(attempt) {
            *left.get_mut() -= 1;
            if *left.get() == 0 {
                left.remove();
            }
        }
    }
}

const MAX_DEFERRED: usize = 2048;
const MAX_DEFERRED_OF_ONE: usize = 256;
/// How long a message without room waits before it is tried again.
const NO_ROOM_PAUSE: Duration = Duration::from_millis(100);
const DEFERRED_MAX_AGE: Duration = Duration::from_secs(300);

enum Received {
    /// The store took it.
    Applied,
    /// A verdict already waiting for this attempt; a resend adds nothing.
    Copy,
    /// Waits behind an earlier message of the attempt; `kept` is `false` when the full queue refused it.
    Queued { kept: bool },
    Transient {
        error: sentinel_store::Error,
        kept: bool,
    },
    /// The store refused it as stale: nothing changed.
    Stale,
}

fn receive_with(
    queue: &Mutex<DeferredQueue>,
    message: &DeferredMessage,
    apply: impl FnOnce(&DeferredMessage) -> sentinel_store::Result<()>,
) -> Received {
    {
        let mut q = queue.lock().unwrap_or_else(|p| p.into_inner());
        if q.holds(message.attempt) {
            if q.waiting(message.attempt, &message.what) {
                return Received::Copy;
            }
            return Received::Queued {
                kept: q.push(message.clone()),
            };
        }
    }
    match apply(message) {
        Ok(()) => Received::Applied,
        Err(error) if error.is_transient() => {
            let kept = queue
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(message.clone());
            Received::Transient { error, kept }
        }
        Err(_) => Received::Stale,
    }
}

enum Retried {
    Applied,
    Aged,
    Stale,
    Transient(sentinel_store::Error),
}

fn retry_with(
    queue: &Mutex<DeferredQueue>,
    max_age: Duration,
    mut apply: impl FnMut(&DeferredMessage) -> sentinel_store::Result<()>,
    mut each: impl FnMut(&DeferredMessage, &Retried),
) {
    loop {
        let head = queue.lock().unwrap_or_else(|p| p.into_inner()).head();
        let Some(message) = head else {
            return;
        };
        let outcome = if message.since.elapsed() >= max_age {
            Retried::Aged
        } else {
            match apply(&message) {
                Ok(()) => Retried::Applied,
                Err(e) if e.is_transient() => Retried::Transient(e),
                Err(_) => Retried::Stale,
            }
        };
        each(&message, &outcome);
        if matches!(outcome, Retried::Transient(_)) {
            return;
        }
        queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .settle(message.id);
    }
}

/// An attempt whose report waits for the database must not be expired before that report is applied.
pub(super) fn shield(due: &mut Vec<(AttemptId, RunId, JobId)>, waiting: &HashSet<AttemptId>) {
    if !waiting.is_empty() {
        due.retain(|(attempt, _, _)| !waiting.contains(attempt));
    }
}

impl Inner {
    pub(super) fn arrivals(&self, f: impl FnOnce(&mut DeferredQueue)) {
        f(&mut self.deferred.lock().unwrap_or_else(|p| p.into_inner()));
    }

    /// Only a transient failure is kept. Without room for it, this worker's messages wait here until there is some, or
    /// until the store takes them; its beats and the other workers go on.
    pub(super) fn receive(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        what: Deferred,
    ) {
        let message = DeferredMessage {
            id: self.next_deferred.fetch_add(1, Ordering::Relaxed),
            worker,
            attempt,
            fence,
            what,
            since: Instant::now(),
        };
        loop {
            let kept = match receive_with(&self.deferred, &message, |m| self.apply(m)) {
                Received::Applied | Received::Copy => return,
                Received::Queued { kept } => kept,
                Received::Transient { error, kept } => {
                    self.failed(false, "worker_message", &error);
                    kept
                }
                Received::Stale => return self.stale(&message, false),
            };
            // A controller that stops drops it: the worker keeps it until the next one confirms it.
            if kept
                || message.since.elapsed() >= DEFERRED_MAX_AGE
                || self.stop.load(Ordering::Acquire)
            {
                return self.counted(kept);
            }
            thread::sleep(NO_ROOM_PAUSE);
        }
    }

    fn apply(&self, m: &DeferredMessage) -> sentinel_store::Result<()> {
        let (worker, attempt, fence) = (m.worker, m.attempt, m.fence);
        match &m.what {
            Deferred::Ack => {
                self.write_store(move |tx| {
                    dispatch::acknowledge(tx, worker, attempt, fence, UnixMillis::steady())
                })?;
                self.stats.acknowledged.fetch_add(1, Ordering::Relaxed);
            }
            Deferred::Decline => {
                self.write_store(move |tx| {
                    dispatch::decline(tx, worker, attempt, fence, UnixMillis::steady())
                })?;
                self.stats.lapsed.fetch_add(1, Ordering::Relaxed);
                self.stats.handed_back.fetch_add(1, Ordering::Relaxed);
                self.released(worker, attempt);
                self.wake();
            }
            Deferred::Report { event, summary } => {
                let event = *event;
                let summary = summary.clone();
                // The marker on disk decides, not the worker. Read here, so the writer touches no file.
                let ended = matches!(
                    event,
                    Event::Passed | Event::AllowedFailure | Event::Failed(_)
                ) && self.log_has_end(worker, attempt);
                let state = self.write_store(move |tx| {
                    let state = dispatch::report(
                        tx,
                        worker,
                        attempt,
                        fence,
                        event,
                        summary.as_deref().map(Vec::as_slice),
                        UnixMillis::steady(),
                        None,
                    )?;
                    if ended {
                        dispatch::log_ended(tx, attempt)?;
                    }
                    Ok(state)
                })?;
                self.stats.reports.fetch_add(1, Ordering::Relaxed);
                // A job that runs again is back in the queue.
                if state.is_terminal() || state == sentinel_core::JobState::Queued {
                    self.released(worker, attempt);
                    self.wake();
                }
            }
            Deferred::Verdict { event, summary } => {
                let (event, summary) = (*event, summary.clone());
                let ended = self.log_has_end(worker, attempt);
                self.write_store(move |tx| {
                    let now = UnixMillis::steady();
                    let summary = summary.as_deref().map(Vec::as_slice);
                    dispatch::verdict(tx, worker, attempt, fence, event, summary, now)?;
                    if ended {
                        dispatch::log_ended(tx, attempt)?;
                    }
                    Ok(())
                })?;
                self.stats.reports.fetch_add(1, Ordering::Relaxed);
                self.released(worker, attempt);
                // For the jobs that waited for this one, and for its cores; memory and disk come with `Settled`.
                self.wake();
            }
            Deferred::Settled { settlement } => {
                let settlement = settlement.clone();
                let freed = self.write_store(move |tx| {
                    let settlement = settlement.as_deref().map(Vec::as_slice);
                    let now = UnixMillis::steady();
                    dispatch::settled(tx, worker, attempt, fence, settlement, now)
                })?;
                if freed {
                    self.wake();
                }
            }
        }
        Ok(())
    }

    fn stale(&self, m: &DeferredMessage, retried: bool) {
        let judges = matches!(m.what, Deferred::Report { .. } | Deferred::Verdict { .. });
        if judges {
            self.stats.stale_reports.fetch_add(1, Ordering::Relaxed);
        }
        // The first try may have been written although nobody heard of it, and then nothing has let go of the attempt yet.
        // Only its own worker may bring that about, and only once it has ended.
        if retried
            && (judges || matches!(m.what, Deferred::Decline))
            && self
                .store
                .read(|c| dispatch::over(c, m.worker, m.attempt, m.fence))
                .unwrap_or(false)
        {
            self.released(m.worker, m.attempt);
            self.wake();
        }
    }

    fn counted(&self, kept: bool) {
        let counter = if kept {
            self.bell.changed();
            &self.stats.deferred_worker_messages
        } else {
            &self.stats.deferred_dropped
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn retry_deferred(&self) {
        retry_with(
            &self.deferred,
            DEFERRED_MAX_AGE,
            |m| self.apply(m),
            |message, retried| match retried {
                Retried::Applied => {}
                Retried::Aged => {
                    self.stats.deferred_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Retried::Stale => self.stale(message, true),
                Retried::Transient(e) => self.failed(false, "worker_message", e),
            },
        );
    }

    pub(super) fn deferred_attempts(&self) -> HashSet<AttemptId> {
        self.deferred
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .attempts()
    }
}

#[cfg(test)]
mod tests {
    use sentinel_store::Error as StoreError;

    use super::*;

    fn message(id: u64, attempt: AttemptId, what: Deferred) -> DeferredMessage {
        DeferredMessage {
            id,
            worker: WorkerId::new(),
            attempt,
            fence: Fence(1),
            what,
            since: Instant::now(),
        }
    }

    fn report() -> Deferred {
        Deferred::Report {
            event: Event::Passed,
            summary: None,
        }
    }

    #[test]
    fn deferred_messages_keep_their_order_protect_their_attempt_and_are_bounded() {
        let (a, b) = (AttemptId::new(), AttemptId::new());
        let mut queue = DeferredQueue::default();
        assert!(queue.push(message(1, a, Deferred::Ack)));
        assert!(queue.holds(a) && !queue.holds(b));
        assert_eq!(queue.attempts(), HashSet::from([a]));
        assert!(queue.push(message(2, a, report())));
        assert!(queue.push(message(3, b, report())));
        assert_eq!(queue.attempts(), HashSet::from([a, b]));
        assert_eq!(queue.head().map(|m| m.id), Some(1));
        queue.settle(2);
        assert_eq!(queue.head().map(|m| m.id), Some(1));
        queue.settle(1);
        assert_eq!(queue.head().map(|m| m.id), Some(2));
        queue.settle(2);
        queue.settle(3);
        assert!(queue.head().is_none() && !queue.holds(a));
        for id in 0..MAX_DEFERRED as u64 {
            assert!(queue.push(message(id, AttemptId::new(), report())));
        }
        assert!(!queue.push(message(u64::MAX, a, report())));
    }

    fn queue() -> Mutex<DeferredQueue> {
        Mutex::new(DeferredQueue::default())
    }

    fn ids(queue: &Mutex<DeferredQueue>) -> Vec<u64> {
        let q = queue.lock().unwrap();
        q.items.iter().map(|m| m.id).collect()
    }

    #[test]
    fn a_transient_store_error_keeps_the_message_and_a_stale_one_drops_it() {
        let errors: [fn() -> StoreError; 3] = [
            || StoreError::WriterUnavailable,
            || StoreError::WriteAmbiguous,
            || StoreError::Overloaded,
        ];
        for error in errors {
            let q = queue();
            let m = message(1, AttemptId::new(), report());
            let got = receive_with(&q, &m, |_| Err(error()));
            assert!(
                matches!(got, Received::Transient { kept: true, .. }),
                "{:?} is kept",
                error()
            );
            assert_eq!(ids(&q), vec![1]);
        }
        let q = queue();
        let got = receive_with(&q, &message(1, AttemptId::new(), report()), |_| {
            Err(StoreError::InvalidInput("stale"))
        });
        assert!(matches!(got, Received::Stale));
        assert!(ids(&q).is_empty(), "a stale message is not kept");
    }

    #[test]
    fn a_refused_report_is_retried_once_and_shields_its_attempt_until_then() {
        let q = queue();
        let (a, other) = (AttemptId::new(), AttemptId::new());
        let m = message(1, a, report());
        let got = receive_with(&q, &m, |_| Err(StoreError::WriterUnavailable));
        assert!(matches!(got, Received::Transient { kept: true, .. }));
        let due = |attempts: &[AttemptId]| -> Vec<(AttemptId, RunId, JobId)> {
            attempts
                .iter()
                .map(|&a| (a, RunId::new(), JobId::new()))
                .collect()
        };
        let mut sweep = due(&[a, other]);
        shield(&mut sweep, &q.lock().unwrap().attempts());
        assert_eq!(
            sweep.iter().map(|d| d.0).collect::<Vec<_>>(),
            vec![other],
            "only the attempt with a waiting verdict is shielded"
        );
        let got = receive_with(&q, &message(2, a, report()), |_| {
            panic!("a copy must not reach the store")
        });
        assert!(matches!(got, Received::Copy));
        assert_eq!(ids(&q), vec![1]);
        let next = Deferred::Report {
            event: Event::FinalizationStarted,
            summary: None,
        };
        let got = receive_with(&q, &message(3, a, next), |_| {
            panic!("a later event waits behind the one already queued")
        });
        assert!(matches!(got, Received::Queued { kept: true }));
        assert_eq!(ids(&q), vec![1, 3]);
        let applied = std::cell::RefCell::new(Vec::new());
        let seen = std::cell::RefCell::new(0);
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |m| {
                applied.borrow_mut().push(m.id);
                Ok(())
            },
            |_, r| {
                assert!(matches!(r, Retried::Applied));
                *seen.borrow_mut() += 1;
            },
        );
        assert_eq!(
            *applied.borrow(),
            vec![1, 3],
            "the queued later event follows it"
        );
        assert_eq!(*seen.borrow(), 2);
        assert!(ids(&q).is_empty());
        let mut sweep = due(&[a]);
        shield(&mut sweep, &q.lock().unwrap().attempts());
        assert_eq!(sweep.len(), 1, "settled: the lease owns it again");
    }

    #[test]
    fn retries_keep_arrival_order_and_stop_at_a_store_that_is_still_down() {
        let q = queue();
        let a = AttemptId::new();
        let got = receive_with(&q, &message(1, a, Deferred::Ack), |_| {
            Err(StoreError::WriteAmbiguous)
        });
        assert!(matches!(got, Received::Transient { kept: true, .. }));
        let got = receive_with(&q, &message(2, a, report()), |_| {
            panic!("a report must wait for the acknowledgement before it")
        });
        assert!(matches!(got, Received::Queued { kept: true }));
        assert_eq!(ids(&q), vec![1, 2]);
        let calls = std::cell::RefCell::new(Vec::new());
        let transient = std::cell::RefCell::new(0);
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |m| {
                calls.borrow_mut().push(m.id);
                Err(StoreError::Overloaded)
            },
            |_, r| {
                if matches!(r, Retried::Transient(_)) {
                    *transient.borrow_mut() += 1;
                }
            },
        );
        assert_eq!(*calls.borrow(), vec![1]);
        assert_eq!(*transient.borrow(), 1);
        assert_eq!(ids(&q), vec![1, 2]);
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |m| {
                calls.borrow_mut().push(m.id);
                Ok(())
            },
            |_, _| {},
        );
        assert_eq!(*calls.borrow(), vec![1, 1, 2]);
        assert!(ids(&q).is_empty());
    }

    #[test]
    fn a_deferred_ack_is_shielded_from_lapse() {
        let q = queue();
        let (a, other) = (AttemptId::new(), AttemptId::new());
        let got = receive_with(&q, &message(1, a, Deferred::Ack), |_| {
            Err(StoreError::WriterUnavailable)
        });
        assert!(matches!(got, Received::Transient { kept: true, .. }));
        let mut due = vec![
            (a, RunId::new(), JobId::new()),
            (other, RunId::new(), JobId::new()),
        ];
        shield(&mut due, &q.lock().unwrap().attempts());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, other);
    }

    #[test]
    fn an_attempt_is_shielded_from_the_arrival_of_a_message_until_the_last_one_is_handled() {
        let mut q = DeferredQueue::default();
        let a = AttemptId::new();
        q.arrived(a);
        q.arrived(a);
        q.handled(a);
        assert_eq!(q.attempts(), HashSet::from([a]));
        q.handled(a);
        assert!(q.attempts().is_empty() && q.arriving.is_empty());
    }

    #[test]
    fn one_worker_does_not_take_the_room_of_the_others() {
        let mut q = DeferredQueue::default();
        let one = message(0, AttemptId::new(), report());
        for _ in 0..MAX_DEFERRED_OF_ONE {
            assert!(q.push(one.clone()));
        }
        assert!(!q.push(one));
        assert!(q.push(message(1, AttemptId::new(), report())));
    }

    #[test]
    fn a_retried_message_that_turns_out_stale_is_settled_as_stale() {
        let q = queue();
        let a = AttemptId::new();
        let _ = receive_with(&q, &message(1, a, report()), |_| {
            Err(StoreError::WriteAmbiguous)
        });
        let outcomes = std::cell::RefCell::new(Vec::new());
        retry_with(
            &q,
            DEFERRED_MAX_AGE,
            |_| Err(StoreError::InvalidInput("stale")),
            |m, r| {
                outcomes
                    .borrow_mut()
                    .push((m.attempt == a, matches!(r, Retried::Stale)))
            },
        );
        assert_eq!(*outcomes.borrow(), vec![(true, true)]);
        assert!(ids(&q).is_empty());
    }

    #[test]
    fn a_message_past_its_retry_window_is_dropped_unapplied() {
        let q = queue();
        let _ = receive_with(&q, &message(1, AttemptId::new(), report()), |_| {
            Err(StoreError::WriterUnavailable)
        });
        let aged = std::cell::RefCell::new(0);
        retry_with(
            &q,
            Duration::ZERO,
            |_| panic!("an aged message must not be applied"),
            |_, r| {
                if matches!(r, Retried::Aged) {
                    *aged.borrow_mut() += 1;
                }
            },
        );
        assert_eq!(*aged.borrow(), 1);
        assert!(ids(&q).is_empty());
    }

    #[test]
    fn a_full_queue_refuses_the_next_transient_message() {
        let q = queue();
        for id in 0..MAX_DEFERRED as u64 {
            let got = receive_with(&q, &message(id, AttemptId::new(), report()), |_| {
                Err(StoreError::WriterUnavailable)
            });
            assert!(matches!(got, Received::Transient { kept: true, .. }));
        }
        let got = receive_with(&q, &message(u64::MAX, AttemptId::new(), report()), |_| {
            Err(StoreError::WriterUnavailable)
        });
        assert!(matches!(got, Received::Transient { kept: false, .. }));
        assert_eq!(ids(&q).len(), MAX_DEFERRED);
    }
}
