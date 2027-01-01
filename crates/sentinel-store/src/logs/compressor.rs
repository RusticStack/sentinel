use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Condvar, Mutex, MutexGuard},
};

use super::segments::compress;

#[derive(Default)]
pub(super) struct Compressor {
    queue: Mutex<Segments>,
    wake: Condvar,
}

#[derive(Default)]
struct Segments {
    waiting: VecDeque<PathBuf>,
    /// Under the queue's lock: a flag beside it could be set after the thread looked and before it sleeps, and nobody
    /// would wake it again.
    closed: bool,
}

impl Compressor {
    fn queue(&self) -> MutexGuard<'_, Segments> {
        self.queue.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn enqueue(&self, path: PathBuf) {
        self.queue().waiting.push_back(path);
        self.wake.notify_one();
    }

    /// Lets [`Compressor::run`] return once nothing waits.
    pub(super) fn close(&self) {
        self.queue().closed = true;
        self.wake.notify_one();
    }

    pub(super) fn run(&self) {
        loop {
            let path = {
                let mut queue = self.queue();
                loop {
                    if let Some(path) = queue.waiting.pop_front() {
                        break path;
                    }
                    if queue.closed {
                        return;
                    }
                    queue = self.wake.wait(queue).unwrap_or_else(|p| p.into_inner());
                }
            };
            let _ = compress(&path);
        }
    }
}

#[cfg(test)]
mod compressor_tests {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn a_compressor_ends_at_whatever_moment_it_is_closed() {
        for round in 0..20_000 {
            let compressor = Arc::new(Compressor::default());
            let thread = std::thread::spawn({
                let compressor = Arc::clone(&compressor);
                move || compressor.run()
            });
            for _ in 0..round % 1000 {
                std::hint::spin_loop();
            }
            compressor.close();
            let patience = Instant::now() + Duration::from_secs(20);
            while !thread.is_finished() {
                assert!(Instant::now() < patience, "asleep in round {round}");
                std::thread::yield_now();
            }
        }
    }
}
