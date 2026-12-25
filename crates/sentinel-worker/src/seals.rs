//! Caches are sealed after a job's verdict, and the verdict is what starts the jobs that need it. A job that restores
//! an entry one of its needs is still sealing here waits for that seal, so it finds what its need left.

use std::{
    path::{Path, PathBuf},
    sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, RunId};

/// How often a wait looks at the attempt's cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(50);

#[derive(Default)]
pub struct Seals {
    held: Mutex<Vec<Held>>,
    changed: Condvar,
}

struct Held {
    attempt: AttemptId,
    run: RunId,
    job: String,
    entry: PathBuf,
}

/// The entries one attempt is sealing, until it is dropped.
pub struct Sealing<'a> {
    seals: &'a Seals,
    attempt: AttemptId,
}

impl Seals {
    fn held(&self) -> MutexGuard<'_, Vec<Held>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn announce(
        &self,
        attempt: AttemptId,
        run: RunId,
        job: &str,
        entries: Vec<PathBuf>,
    ) -> Sealing<'_> {
        self.held().extend(entries.into_iter().map(|entry| Held {
            attempt,
            run,
            job: job.to_owned(),
            entry,
        }));
        Sealing {
            seals: self,
            attempt,
        }
    }

    /// Returns when none of `needs`, jobs of `run`, is sealing `entry` any more, or at `until`, or when `cancel` is set.
    pub fn wait<'n>(
        &self,
        run: RunId,
        needs: impl Iterator<Item = &'n str> + Clone,
        entry: &Path,
        until: Instant,
        cancel: &AtomicBool,
    ) {
        let mut held = self.held();
        while held
            .iter()
            .any(|h| h.run == run && h.entry == entry && needs.clone().any(|need| need == h.job))
            && Instant::now() < until
            && !cancel.load(Ordering::Acquire)
        {
            held = self
                .changed
                .wait_timeout(held, CANCEL_POLL)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

impl Drop for Sealing<'_> {
    fn drop(&mut self) {
        let mut held = self.seals.held();
        held.retain(|h| h.attempt != self.attempt);
        self.seals.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn only_a_job_that_needs_the_sealing_one_waits_for_that_entry() {
        let seals = Seals::default();
        let run = RunId::new();
        let entry = PathBuf::from("/cache/deps");
        let sealing = seals.announce(AttemptId::new(), run, "install", vec![entry.clone()]);
        let never = AtomicBool::new(false);
        let until = Instant::now() + LONG;
        seals.wait(RunId::new(), ["install"].into_iter(), &entry, until, &never);
        seals.wait(run, ["lint"].into_iter(), &entry, until, &never);
        seals.wait(
            run,
            ["install"].into_iter(),
            Path::new("/cache/other"),
            until,
            &never,
        );
        assert!(Instant::now() < until, "none of these is about the entry");

        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                seals.wait(run, ["lint", "install"].into_iter(), &entry, until, &never);
                assert!(
                    done.load(Ordering::Acquire),
                    "returned before the seal ended"
                );
            });
            std::thread::sleep(Duration::from_millis(100));
            done.store(true, Ordering::Release);
            drop(sealing);
        });
        assert!(Instant::now() < until);
    }

    #[test]
    fn a_wait_ends_with_its_deadline_and_with_a_cancel() {
        let seals = Seals::default();
        let run = RunId::new();
        let entry = PathBuf::from("/cache/deps");
        let _sealing = seals.announce(AttemptId::new(), run, "install", vec![entry.clone()]);
        let began = Instant::now();
        let soon = began + Duration::from_millis(20);
        seals.wait(
            run,
            ["install"].into_iter(),
            &entry,
            soon,
            &AtomicBool::new(false),
        );
        let canceled = AtomicBool::new(true);
        seals.wait(
            run,
            ["install"].into_iter(),
            &entry,
            began + LONG,
            &canceled,
        );
        assert!(began.elapsed() < LONG);
    }
}
