//! The bounded workers behind a lane. Remote work runs for several tenants at once, so a remote that
//! never answers holds its own tenant's share of them and nobody else's; a panic costs one item.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, Sender, channel},
    },
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{RepoId, TenantId, UnixMillis};
use sentinel_store::{Changes, Error as StoreError, Wake};

/// Items a lane works on at once, and how many of them one tenant may have.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    pub workers: usize,
    pub per_tenant: usize,
}

impl Default for Share {
    fn default() -> Self {
        Self {
            workers: 8,
            per_tenant: 2,
        }
    }
}

/// The longest rest while an item has a due time. Those are of the wall clock, so this is how late a step of that clock is
/// noticed.
const REST: Duration = Duration::from_secs(10);
/// The longest rest while no item has one: only a change of the store can bring work then.
const EMPTY_REST: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(crate) struct Pace {
    /// The shortest time between two looks at the store that nobody asked for.
    pub idle: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
}

impl Pace {
    fn backoff(&self, failures: u32) -> Duration {
        self.min_backoff
            .saturating_mul(1u32 << failures.min(5))
            .min(self.max_backoff)
    }
}

#[derive(Default)]
struct Told {
    asked: bool,
    changed: bool,
}

#[derive(Clone)]
pub struct Waker {
    state: Arc<(Mutex<Told>, Condvar)>,
}

impl Waker {
    fn new() -> Waker {
        Waker {
            state: Arc::default(),
        }
    }

    pub fn wake(&self) {
        let (told, cv) = &*self.state;
        lock(told).asked = true;
        cv.notify_one();
    }

    fn changed(&self) {
        let (told, cv) = &*self.state;
        if !std::mem::replace(&mut lock(told).changed, true) {
            cv.notify_one();
        }
    }

    /// Sleeps until somebody asks, for `idle` at least once the store has changed, and for `rest` at most. What
    /// arrives before the wait is not lost.
    fn wait(&self, idle: Duration, rest: Duration) {
        let began = Instant::now();
        let (told, cv) = &*self.state;
        let mut told = lock(told);
        while !told.asked {
            let limit = if told.changed { idle } else { rest };
            let left = limit.saturating_sub(began.elapsed());
            if left.is_zero() {
                break;
            }
            (told, _) = cv
                .wait_timeout(told, left)
                .unwrap_or_else(|p| p.into_inner());
        }
        *told = Told::default();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// What is running. One item per repository at a time, which is what keeps a stream in order.
#[derive(Clone)]
pub(crate) struct Busy {
    share: Share,
    running: Vec<(TenantId, RepoId)>,
}

impl Busy {
    pub fn free(&self) -> usize {
        self.share.workers.saturating_sub(self.running.len())
    }

    pub fn allows(&self, tenant: TenantId, repo: RepoId) -> bool {
        self.free() > 0
            && self.running.iter().all(|(_, r)| *r != repo)
            && self.running.iter().filter(|(t, _)| *t == tenant).count() < self.share.per_tenant
    }

    pub fn admit(&mut self, tenant: TenantId, repo: RepoId) -> bool {
        let admitted = self.allows(tenant, repo);
        if admitted {
            self.running.push((tenant, repo));
        }
        admitted
    }

    fn release(&mut self, repo: RepoId) {
        self.running.retain(|(_, r)| *r != repo);
    }
}

pub(crate) struct Next<T> {
    pub items: Vec<T>,
    /// Work was done that may have made more due, so look again without waiting.
    pub again: bool,
    /// When the first item is due, those that found no place included.
    pub due: Option<UnixMillis>,
}

pub(crate) trait Work: Send + Sync + 'static {
    type Item: Send + 'static;

    fn key(item: &Self::Item) -> (TenantId, RepoId);

    /// Of the store the items are in.
    fn changes(&self) -> &Changes;

    /// The items to start now, each one admitted by `busy`.
    fn next(&self, busy: Busy) -> Result<Next<Self::Item>, StoreError>;

    /// Carry one item to its recorded outcome. An error is a store that could not record it; the
    /// item stays due and the lane backs off.
    fn run(&self, item: Self::Item, stop: &AtomicBool) -> Result<(), StoreError>;

    fn failed(&self, error: &StoreError);
}

struct Shared<W> {
    work: W,
    /// The repositories whose item ended, and whether its outcome was recorded.
    done: Mutex<Vec<(RepoId, bool)>>,
    waker: Waker,
    stop: Arc<AtomicBool>,
}

pub(crate) struct Pool {
    stop: Arc<AtomicBool>,
    waker: Waker,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Pool {
    pub fn start<W: Work>(name: &str, work: W, share: Share, pace: Pace) -> std::io::Result<Pool> {
        let shared = Arc::new(Shared {
            work,
            done: Mutex::new(Vec::new()),
            waker: Waker::new(),
            stop: Arc::new(AtomicBool::new(false)),
        });
        let (send, receive) = channel();
        let receive = Arc::new(Mutex::new(receive));
        // Dropped on an early return, which ends the threads already started.
        let mut pool = Pool {
            stop: Arc::clone(&shared.stop),
            waker: shared.waker.clone(),
            threads: Vec::with_capacity(share.workers + 1),
        };
        {
            let shared = Arc::clone(&shared);
            pool.threads
                .push(sentinel_core::vital::spawn(name, move || {
                    shared.drive(send, share, pace)
                })?);
        }
        for n in 0..share.workers {
            let (shared, receive) = (Arc::clone(&shared), Arc::clone(&receive));
            pool.threads.push(sentinel_core::vital::spawn(
                format!("{name}-{n}"),
                move || shared.serve(&receive),
            )?);
        }
        Ok(pool)
    }

    pub fn waker(&self) -> Waker {
        self.waker.clone()
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.waker.wake();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl<W: Work> Shared<W> {
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Hand due items to free workers until stopped. The sender leaves with it, which ends the workers.
    fn drive(&self, send: Sender<W::Item>, share: Share, pace: Pace) {
        let mut busy = Busy {
            share,
            running: Vec::with_capacity(share.workers),
        };
        let mut failures: u32 = 0;
        let waker = self.waker.clone();
        let wake: Arc<Wake> = Arc::new(move || waker.changed());
        self.work.changes().watch(&wake);
        while !self.stopping() {
            // Before the look, so that a commit it does not see ends the rest.
            self.work.changes().arm();
            let mut unrecorded = false;
            for (repo, recorded) in lock(&self.done).drain(..) {
                busy.release(repo);
                unrecorded |= !recorded;
            }
            let next = if unrecorded {
                None
            } else {
                match catch_unwind(AssertUnwindSafe(|| self.work.next(busy.clone())))
                    .unwrap_or(Err(StoreError::WriterPanicked))
                {
                    Ok(next) => Some(next),
                    Err(error) => {
                        self.work.failed(&error);
                        None
                    }
                }
            };
            let Some(next) = next else {
                failures = failures.saturating_add(1);
                let backoff = pace.backoff(failures);
                self.waker.wait(backoff, backoff);
                continue;
            };
            failures = 0;
            let idle = next.items.is_empty() && !next.again;
            for item in next.items {
                let (tenant, repo) = W::key(&item);
                busy.admit(tenant, repo);
                if send.send(item).is_err() {
                    return;
                }
            }
            if idle {
                let rest = next.due.map_or(EMPTY_REST, |due| {
                    let left = due.0.saturating_sub(UnixMillis::now().0).max(0);
                    Duration::from_millis(left.unsigned_abs()).min(REST)
                });
                self.waker.wait(pace.idle, rest.max(pace.idle));
            }
        }
    }

    fn serve(&self, receive: &Mutex<Receiver<W::Item>>) {
        loop {
            let next = lock(receive).recv();
            let Ok(item) = next else {
                return;
            };
            let (_, repo) = W::key(&item);
            // A stop kills the Git command an item waits on instead of waiting out its deadline.
            let recorded = !self.stopping()
                && sentinel_git::cancel_scope(Arc::clone(&self.stop), || {
                    catch_unwind(AssertUnwindSafe(|| self.work.run(item, &self.stop)))
                })
                .is_ok_and(|outcome| match outcome {
                    Ok(()) => true,
                    Err(error) => {
                        self.work.failed(&error);
                        false
                    }
                });
            lock(&self.done).push((repo, recorded));
            self.waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Quiet {
        changes: Changes,
        looks: AtomicUsize,
        due: Mutex<Option<UnixMillis>>,
    }

    impl Work for Arc<Quiet> {
        type Item = (TenantId, RepoId);

        fn key(item: &Self::Item) -> (TenantId, RepoId) {
            *item
        }

        fn changes(&self) -> &Changes {
            &self.changes
        }

        fn next(&self, _: Busy) -> Result<Next<Self::Item>, StoreError> {
            self.looks.fetch_add(1, Ordering::SeqCst);
            Ok(Next {
                items: Vec::new(),
                again: false,
                due: lock(&self.due).take(),
            })
        }

        fn run(&self, _: Self::Item, _: &AtomicBool) -> Result<(), StoreError> {
            Ok(())
        }

        fn failed(&self, _: &StoreError) {}
    }

    #[test]
    fn a_lane_with_nothing_due_looks_again_only_for_a_change_a_due_time_or_a_wake() {
        let quiet = Arc::new(Quiet::default());
        let share = Share {
            workers: 1,
            per_tenant: 1,
        };
        let ms = Duration::from_millis;
        let pace = Pace {
            idle: ms(20),
            min_backoff: ms(20),
            max_backoff: ms(20),
        };
        let pool = Pool::start("test", Arc::clone(&quiet), share, pace).unwrap();
        let looks = |wanted: usize, after: &str| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while quiet.looks.load(Ordering::SeqCst) < wanted {
                assert!(Instant::now() < deadline, "no look after {after}");
                thread::sleep(ms(1));
            }
            thread::sleep(ms(200));
            assert_eq!(quiet.looks.load(Ordering::SeqCst), wanted, "{after}");
        };
        looks(1, "the start");
        *lock(&quiet.due) = Some(UnixMillis(UnixMillis::now().0 + 1_500));
        quiet.changes.nudge();
        looks(2, "a commit");
        looks(3, "the due time");
        pool.waker().wake();
        looks(4, "a wake");
    }

    #[test]
    fn a_tenant_gets_its_share_and_a_repository_one_item_at_a_time() {
        let mut busy = Busy {
            share: Share {
                workers: 3,
                per_tenant: 2,
            },
            running: Vec::new(),
        };
        let (one, two, three) = (TenantId::new(), TenantId::new(), TenantId::new());
        let first = RepoId::new();
        assert!(busy.admit(one, first));
        assert!(!busy.admit(one, first), "a stream stays in order");
        assert!(busy.admit(one, RepoId::new()));
        assert!(!busy.admit(one, RepoId::new()), "over the tenant's share");
        assert!(busy.admit(two, RepoId::new()), "another tenant's place");
        assert_eq!(busy.free(), 0);
        assert!(!busy.admit(three, RepoId::new()));
        busy.release(first);
        assert!(busy.admit(three, RepoId::new()));
    }
}
