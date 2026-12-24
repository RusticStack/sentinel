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
    time::Duration,
};

use sentinel_core::{RepoId, TenantId};
use sentinel_store::Error as StoreError;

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

#[derive(Clone, Copy)]
pub(crate) struct Pace {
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

#[derive(Clone)]
pub struct Waker {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl Waker {
    fn new() -> Waker {
        Waker {
            state: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    pub fn wake(&self) {
        let (flag, cv) = &*self.state;
        *lock(flag) = true;
        cv.notify_one();
    }

    /// A wake that arrives before the wait is not lost.
    fn wait(&self, timeout: Duration) {
        let (flag, cv) = &*self.state;
        let mut flag = lock(flag);
        if !*flag {
            (flag, _) = cv
                .wait_timeout(flag, timeout)
                .unwrap_or_else(|p| p.into_inner());
        }
        *flag = false;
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
}

pub(crate) trait Work: Send + Sync + 'static {
    type Item: Send + 'static;

    fn key(item: &Self::Item) -> (TenantId, RepoId);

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
            pool.threads.push(
                thread::Builder::new()
                    .name(name.to_owned())
                    .spawn(move || shared.drive(send, share, pace))?,
            );
        }
        for n in 0..share.workers {
            let (shared, receive) = (Arc::clone(&shared), Arc::clone(&receive));
            pool.threads.push(
                thread::Builder::new()
                    .name(format!("{name}-{n}"))
                    .spawn(move || shared.serve(&receive))?,
            );
        }
        Ok(pool)
    }

    pub fn waker(&self) -> Waker {
        self.waker.clone()
    }

    /// Whether every thread still runs. One ends before a shutdown only by a panic outside its items.
    pub fn running(&self) -> bool {
        self.threads.iter().all(|thread| !thread.is_finished())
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
        while !self.stopping() {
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
                self.waker.wait(pace.backoff(failures));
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
                self.waker.wait(pace.idle);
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
