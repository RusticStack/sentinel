//! A thread that works through a queue in the store. It sleeps until a commit or until its next row falls due, and ends
//! with its owner.

use std::{
    sync::{Arc, Condvar, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use sentinel_core::UnixMillis;

use crate::{Connection, Result, Store};

pub struct Lane {
    store: Arc<Store>,
    stop: Arc<Stop>,
    thread: Option<JoinHandle<()>>,
}

impl Lane {
    /// `run` returns once a stop is requested; the process is told if it ends before.
    pub fn start(
        name: &str,
        store: Arc<Store>,
        run: impl FnOnce(&Store, &Stop) + Send + 'static,
    ) -> Lane {
        let stop = Arc::new(Stop::default());
        let thread = sentinel_core::vital::spawn(name, {
            let (store, stop) = (Arc::clone(&store), Arc::clone(&stop));
            move || run(&store, &stop)
        })
        .expect("spawn a store lane");
        Lane {
            store,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        *self
            .stop
            .requested
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = true;
        self.stop.wake.notify_all();
        self.store.changes().nudge();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Default)]
pub struct Stop {
    requested: Mutex<bool>,
    wake: Condvar,
}

impl Stop {
    /// A lane reads the store's generation before it asks: a stop after that has moved the generation, so [`Stop::idle`]
    /// returns at once.
    pub fn requested(&self) -> bool {
        *self.requested.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sleeps for `timeout`, or until a stop is requested.
    pub fn wait(&self, timeout: Duration) {
        let requested = self.requested.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self
            .wake
            .wait_timeout_while(requested, timeout, |requested| !*requested);
    }

    /// Sleeps until a commit after `seen` or until the next row falls due, at the latest until `ceiling`. It lasts until
    /// `gap` after `polled` in any case: on a busy store that is one read of the queue per gap and not one per commit.
    pub fn idle(
        &self,
        store: &Store,
        seen: u64,
        polled: Instant,
        ceiling: Instant,
        gap: Duration,
        next_due_ms: impl FnOnce(&Connection) -> Result<Option<i64>>,
    ) {
        // A commit since `seen` ends the wait at once, so the read would be wasted.
        let deadline = if store.changes().generation() == seen
            && let Ok(Some(due_ms)) = store.read(next_due_ms)
        {
            let wait_ms = due_ms.saturating_sub(UnixMillis::now().0).max(0) as u64;
            ceiling.min(polled + Duration::from_millis(wait_ms))
        } else {
            ceiling
        };
        store.changes().wait_past(seen, deadline);
        if let Some(rest) = gap.checked_sub(polled.elapsed()) {
            self.wait(rest);
        }
    }
}

/// The pause after `failures` failures in a row: twice the last one, from `min` to `max`.
pub fn backoff(min: Duration, max: Duration, failures: u32) -> Duration {
    min.saturating_mul(1 << failures.min(6)).min(max)
}
