//! Caches are sealed after a job's verdict, and the verdict is what starts the jobs that need it. A job that restores
//! an entry one of its needs is still sealing here waits for that seal, so it finds what its need left. Where an entry
//! has nothing to restore yet, any job waits for the one that is sealing it: that ends sooner than doing without. An entry
//! is free as soon as its own seal ended, whatever else its job still has to put away.

use std::{
    mem::DropGuard,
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

impl Seals {
    fn held(&self) -> MutexGuard<'_, Vec<Held>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The entries one attempt is sealing, each until [`Seals::release`], and all until what this returns is dropped.
    pub fn announce(
        &self,
        attempt: AttemptId,
        run: RunId,
        job: &str,
        entries: Vec<PathBuf>,
    ) -> impl Drop + '_ {
        self.held().extend(entries.into_iter().map(|entry| Held {
            attempt,
            run,
            job: job.to_owned(),
            entry,
        }));
        DropGuard::new(attempt, |attempt| {
            self.held().retain(|h| h.attempt != attempt);
            self.changed.notify_all();
        })
    }

    /// The attempt is done with this entry: it holds a whole generation, or none will come.
    pub fn release(&self, attempt: AttemptId, entry: &Path) {
        self.held()
            .retain(|h| h.attempt != attempt || h.entry != entry);
        self.changed.notify_all();
    }

    /// Returns when none of `needs`, jobs of `run`, is sealing `entry` any more, or with `empty` when nobody is, or at
    /// `until`, or when `cancel` is set.
    pub fn wait<'n>(
        &self,
        run: RunId,
        needs: impl Iterator<Item = &'n str> + Clone,
        entry: &Path,
        empty: bool,
        until: Instant,
        cancel: &AtomicBool,
    ) {
        let mut held = self.held();
        while held.iter().any(|h| {
            h.entry == entry && (empty || h.run == run && needs.clone().any(|need| need == h.job))
        }) && Instant::now() < until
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
        seals.wait(
            RunId::new(),
            ["install"].into_iter(),
            &entry,
            false,
            until,
            &never,
        );
        seals.wait(run, ["lint"].into_iter(), &entry, false, until, &never);
        seals.wait(
            run,
            ["install"].into_iter(),
            Path::new("/cache/other"),
            true,
            until,
            &never,
        );
        assert!(Instant::now() < until, "none of these is about the entry");

        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                seals.wait(
                    run,
                    ["lint", "install"].into_iter(),
                    &entry,
                    false,
                    until,
                    &never,
                );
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
    fn any_job_waits_for_the_first_content_of_an_entry() {
        let seals = Seals::default();
        let entry = PathBuf::from("/cache/deps");
        let sealing = seals.announce(AttemptId::new(), RunId::new(), "build", vec![entry.clone()]);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (until, never) = (Instant::now() + LONG, AtomicBool::new(false));
                seals.wait(RunId::new(), [].into_iter(), &entry, true, until, &never);
                assert!(
                    done.load(Ordering::Acquire),
                    "returned before the seal ended"
                );
            });
            std::thread::sleep(Duration::from_millis(100));
            done.store(true, Ordering::Release);
            drop(sealing);
        });
    }

    #[test]
    fn a_released_entry_is_free_and_the_others_of_its_job_are_not() {
        let seals = Seals::default();
        let (first, second) = (PathBuf::from("/cache/deps"), PathBuf::from("/cache/target"));
        let attempt = AttemptId::new();
        let entries = vec![first.clone(), second.clone()];
        let _sealing = seals.announce(attempt, RunId::new(), "build", entries);
        seals.release(AttemptId::new(), &second);
        seals.release(attempt, &first);
        let free = |entry: &Path| {
            let (until, never) = (
                Instant::now() + Duration::from_millis(200),
                AtomicBool::new(false),
            );
            seals.wait(RunId::new(), [].into_iter(), entry, true, until, &never);
            Instant::now() < until
        };
        assert!(free(&first));
        assert!(!free(&second));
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
            false,
            soon,
            &AtomicBool::new(false),
        );
        let canceled = AtomicBool::new(true);
        seals.wait(
            run,
            ["install"].into_iter(),
            &entry,
            true,
            began + LONG,
            &canceled,
        );
        assert!(began.elapsed() < LONG);
    }
}
