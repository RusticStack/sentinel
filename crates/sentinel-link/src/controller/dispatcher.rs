//! The dispatcher: when it wakes, and what one pass does beside placing jobs.

use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, UnixMillis, WorkerId};
use sentinel_protocol::{
    negotiate::MAX_CANCEL_PUSH,
    update::{Request, SELF_UPDATE},
    windows::WINDOWS_IMAGES,
};
use sentinel_store::{
    Wake, approvals, dispatch, locks, settings::UpdateMode, sweep::Swept, updates, windows_images,
    windows_key, workers,
};

use super::{Inner, Peer, deferred::shield};
use crate::session;

pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
/// The longest rest of a dispatcher with nothing to watch. Nothing is due then: it bounds what a mistake could cost.
const DISPATCH_REST: Duration = Duration::from_secs(60);

/// How often it is looked whether a job waits for disk that a worker did not state. No part of placing a burst.
const DISK_ASK_INTERVAL: Duration = Duration::from_secs(5);

/// How often it is looked whether a worker is to follow to the release of its controller.
const FOLLOW_INTERVAL: Duration = Duration::from_secs(5);

/// What the dispatcher waits at between two passes.
#[derive(Default)]
pub(super) struct Bell {
    told: Mutex<Told>,
    cv: Condvar,
}

#[derive(Default)]
struct Told {
    rung: bool,
    changed: bool,
    /// The dispatcher waits longer than [`RECONCILE_INTERVAL`], so a change has to wake it.
    resting: bool,
}

impl Bell {
    fn told(&self) -> std::sync::MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Asks for a pass now.
    pub(super) fn ring(&self) {
        self.told().rung = true;
        self.cv.notify_one();
    }

    /// Asks for a pass within [`RECONCILE_INTERVAL`] of the last one.
    pub(super) fn changed(&self) {
        let mut told = self.told();
        told.changed = true;
        if told.resting {
            self.cv.notify_one();
        }
    }

    /// Waits `rest` after `last`, or less when asked. What was asked before the wait is not lost.
    fn wait(&self, last: Instant, rest: Duration) {
        let mut told = self.told();
        while !told.rung {
            let limit = if told.changed {
                rest.min(RECONCILE_INTERVAL)
            } else {
                rest
            };
            let left = limit.saturating_sub(last.elapsed());
            if left.is_zero() {
                break;
            }
            told.resting = limit > RECONCILE_INTERVAL;
            (told, _) = self
                .cv
                .wait_timeout(told, left)
                .unwrap_or_else(|p| p.into_inner());
        }
        *told = Told::default();
    }
}

impl Inner {
    /// Returns whether every connected worker was told what it has to know.
    fn dispatch_pass(&self) -> bool {
        if self.cancel_hint.swap(false, Ordering::AcqRel) {
            self.cancel_push_pass();
        }
        self.retry_deferred();
        let now = UnixMillis::steady();
        match self
            .store
            .read(|c| dispatch::expired_scoped(c, self.store.leases(), now))
            .map(|mut due| {
                shield(&mut due, &self.deferred_attempts());
                due
            }) {
            Ok(due) if !due.is_empty() => {
                let ends: Vec<(AttemptId, bool)> = due
                    .iter()
                    .map(|&(attempt, run, job)| (attempt, self.logs.has_end(run, job, attempt)))
                    .collect();
                let leases = Arc::clone(self.store.leases());
                match self.write_store(move |tx| {
                    dispatch::expire_batch(tx, &leases, &ends, UnixMillis::steady())
                }) {
                    Ok(swept) => {
                        self.stats
                            .expired
                            .fetch_add(swept.done as u64, Ordering::Relaxed);
                        self.swept("expire", swept);
                    }
                    Err(e) => self.failed(false, "expire", &e),
                }
            }
            Ok(_) => {}
            Err(e) => self.failed(false, "expire", &e),
        }
        self.sweep(
            "queue_timeout",
            Some(&self.stats.queue_timeouts),
            self.store.read(|c| dispatch::any_queued_too_long(c, now)),
            move |tx| dispatch::sweep_queue_timeouts(tx, now),
        );
        self.sweep(
            "lock_wait",
            Some(&self.stats.lock_timeouts),
            self.store.read(|c| locks::any_overdue(c, now)),
            move |tx| locks::sweep_waits(tx, now),
        );
        self.sweep(
            "approval",
            None,
            self.store.read(|c| approvals::any_due(c, now)),
            move |tx| approvals::sweep_due(tx, now),
        );
        let deferred = self.deferred_attempts();
        self.sweep(
            "lapse",
            Some(&self.stats.lapsed),
            self.store
                .read(|c| dispatch::unacknowledged(c, now))
                .map(|due| due.iter().any(|attempt| !deferred.contains(attempt))),
            move |tx| dispatch::lapse_due(tx, now, |attempt| deferred.contains(&attempt)),
        );
        self.uninstall_pass();
        self.revocation_pass(now);
        let exposure_told = self.exposure_pass();
        self.placement_pass();
        self.disk_pass();
        self.activation_pass();
        self.update_pass();
        self.prefetch_pass() && exposure_told
    }

    /// Writes only when a read found something due.
    fn sweep(
        &self,
        what: &'static str,
        counter: Option<&AtomicU64>,
        due: sentinel_store::Result<bool>,
        sweep: impl FnOnce(&sentinel_store::Transaction<'_>) -> sentinel_store::Result<Swept>
        + Send
        + 'static,
    ) {
        let swept = match due {
            Ok(false) => return,
            Ok(true) => self.write_store(sweep),
            Err(e) => Err(e),
        };
        match swept {
            Ok(swept) => {
                if let Some(counter) = counter {
                    counter.fetch_add(swept.done as u64, Ordering::Relaxed);
                }
                self.swept(what, swept);
            }
            Err(e) => self.failed(false, what, &e),
        }
    }

    /// One read for every connected worker; a failed read or send is left to the
    /// heartbeat, which repeats every pending cancel anyway.
    fn cancel_push_pass(&self) {
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return;
        }
        let workers: Vec<WorkerId> = peers.iter().map(|(w, _)| *w).collect();
        let pending = match self.store.read(move |c| {
            workers
                .iter()
                .map(|&w| dispatch::cancel_pending(c, w))
                .collect::<sentinel_store::Result<Vec<_>>>()
        }) {
            Ok(pending) => pending,
            Err(e) => return self.failed(false, "cancel_push", &e),
        };
        for (attempts, (_, peer)) in pending.iter().zip(&peers) {
            for chunk in attempts.chunks(MAX_CANCEL_PUSH) {
                if session::cancel(&peer.sender, chunk).is_ok() {
                    self.stats
                        .cancels_pushed
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                }
            }
        }
    }

    /// Tells a worker that was just welcomed whether other people can get root on its machine. Without that it gets no
    /// session: it would keep a tenant's files readable where it must not.
    pub(super) fn state_exposure(&self, worker: WorkerId, peer: &Peer) -> bool {
        let mut sent = peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner());
        let Ok(marked) = self.store.read(workers::exposed) else {
            return false;
        };
        let exposed = marked.contains(&worker);
        *sent = Some(exposed);
        session::exposed(&peer.sender, exposed).is_ok()
    }

    /// Before placement, so that a job placed after a change runs under it.
    /// Returns whether every worker knows it.
    fn exposure_pass(&self) -> bool {
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        if peers.is_empty() {
            return true;
        }
        let marked = match self.store.read(workers::exposed) {
            Ok(marked) => marked,
            Err(e) => {
                self.failed(false, "exposure", &e);
                return false;
            }
        };
        let mut told = true;
        for (worker, peer) in peers {
            let mut sent = peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner());
            let exposed = marked.contains(&worker);
            if sent.is_some_and(|told| told != exposed) {
                if session::exposed(&peer.sender, exposed).is_ok() {
                    *sent = Some(exposed);
                } else {
                    told = false;
                }
            }
        }
        told
    }

    /// Sends the key for the Windows images to the workers whose image an administrator has activated. That it was sent is
    /// written down first: a controller that stops in between has nothing activated twice.
    fn activation_pass(&self) {
        let waiting = match self.store.read(windows_images::waiting) {
            Ok(waiting) => waiting,
            Err(e) => return self.failed(true, "windows activation", &e),
        };
        for (worker, image) in waiting {
            let peer = self.peer(worker);
            let Some(peer) = peer.filter(|peer| peer.protocol >= WINDOWS_IMAGES) else {
                continue;
            };
            let master = self
                .source_key
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let Some(master) = master else { return };
            let (edition, key) = match self.store.read(|c| windows_key::open(c, &master)) {
                Ok(Some(found)) => found,
                Ok(None) => return,
                Err(e) => return self.failed(false, "windows activation", &e),
            };
            match self.write_store(move |tx| windows_images::give(tx, worker, UnixMillis::now())) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => return self.failed(true, "windows activation", &e),
            }
            let message = session::ServerMessage::ActivateWindows {
                image,
                edition,
                key,
            };
            // Any other failure may have come after the worker had it. It ends the session, and the next one says how the
            // image is.
            if session::push(&peer.sender, &message).is_err_and(|e| session::is_busy(&e)) {
                let _ = self.write_store(move |tx| windows_images::not_given(tx, worker));
            }
        }
    }

    /// Has the workers follow to the release this controller runs, one after another.
    fn update_pass(&self) {
        let Some(version) = self.release.get() else {
            return;
        };
        let mut at = self.followed_at.lock().unwrap_or_else(|p| p.into_inner());
        if Instant::now() < *at {
            return;
        }
        *at = Instant::now() + FOLLOW_INTERVAL;
        drop(at);
        let online: Vec<updates::Online> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, peer)| peer.protocol >= SELF_UPDATE)
            .map(|(worker, peer)| updates::Online {
                worker: *worker,
                // One that cannot run jobs states no cores.
                able: (peer.ranked() && peer.cpu_millis > 0).then_some(peer.since),
            })
            .collect();
        let follow = self.store.settings().updates.mode != UpdateMode::Off;
        let now = UnixMillis::steady();
        let target = updates::Target {
            version,
            follow,
            online: &online,
        };
        match self.store.read(|c| updates::is_due(c, target, now)) {
            Ok(false) => return,
            Ok(true) => {}
            Err(e) => return self.failed(false, "worker updates", &e),
        }
        let to = version.clone();
        let told = self.write_store(move |tx| {
            let target = updates::Target {
                version: &to,
                follow,
                online: &online,
            };
            updates::advance(tx, target, now)
        });
        let updates::Tell {
            worker,
            number,
            again,
        } = match told {
            Ok(Some(told)) => told,
            Ok(None) => return,
            Err(e) => return self.failed(false, "worker updates", &e),
        };
        let message = session::ServerMessage::Update(Request {
            number,
            version: version.clone(),
            again,
        });
        // Any other failure may have come after the worker had it. Then it comes back with the version, or says why not.
        let sent = self
            .peer(worker)
            .map(|peer| session::push(&peer.sender, &message));
        if sent.is_none_or(|sent| sent.is_err_and(|e| session::is_busy(&e))) {
            let _ = self.write_store(move |tx| updates::not_told(tx, worker));
        }
    }

    /// A worker states its disk only when it moved by [`session::disk_slack`]. Where a job may wait for no more than that,
    /// the worker is asked for the figure of now.
    fn disk_pass(&self) {
        let mut at = self.disk_asked_at.lock().unwrap_or_else(|p| p.into_inner());
        if at.is_some_and(|at| at.elapsed() < DISK_ASK_INTERVAL) {
            return;
        }
        let needs = match self.store.read(dispatch::disk_wanted) {
            Ok(needs) if needs.is_empty() => return,
            Ok(needs) => needs,
            Err(e) => return self.failed(true, "disk", &e),
        };
        *at = Some(Instant::now());
        let peers: Vec<(WorkerId, Arc<Peer>)> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, p)| p.ranked())
            .map(|(w, p)| (*w, Arc::clone(p)))
            .collect();
        for (worker, peer) in peers {
            let free = match self.store.read(|c| dispatch::free_capacity(c, worker)) {
                Ok(free) => free.disk_bytes,
                Err(e) if Self::benign(&e) => continue,
                Err(e) => return self.failed(true, "disk", &e),
            };
            let stated = peer.disk_bytes.load(Ordering::Relaxed);
            let slack = session::disk_slack(stated.unsigned_abs());
            let most = free.saturating_add_unsigned(slack);
            if stated == 0 || needs.range(free + 1..=most).next().is_none() {
                continue;
            }
            // One that cannot be told now is asked the next time.
            if let Some(exposed) = *peer.exposed_sent.lock().unwrap_or_else(|p| p.into_inner()) {
                let _ = session::exposed(&peer.sender, exposed);
            }
        }
    }

    fn swept(&self, what: &'static str, swept: Swept) {
        if let Some(error) = &swept.error {
            self.stats
                .sweep_errors
                .fetch_add(swept.failed as u64 - 1, Ordering::Relaxed);
            self.failed(false, what, error);
        }
    }

    /// An uninstall is a drain plus a revoke once the accepted work has settled; the revocation pass
    /// that follows closes the session and fences whatever is left.
    fn uninstall_pass(&self) {
        match self.store.read(workers::uninstalling) {
            Ok(false) => {}
            Ok(true) => {
                if let Err(e) =
                    self.write_store(|tx| workers::settle_uninstalls(tx, UnixMillis::now()))
                {
                    self.failed(false, "uninstall", &e);
                }
            }
            Err(e) => self.failed(false, "uninstall", &e),
        }
    }

    fn revocation_pass(&self, now: UnixMillis) {
        let stamp = match self.store.read(dispatch::revocations) {
            Ok(stamp) => stamp,
            Err(e) => return self.failed(false, "revocation", &e),
        };
        if *self.revocations.lock().unwrap_or_else(|p| p.into_inner()) == stamp {
            return;
        }
        let connected: Vec<WorkerId> = self
            .fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        match self
            .store
            .read(move |c| dispatch::revoked_among(c, &connected))
        {
            Ok(revoked) => {
                for worker in revoked {
                    if let Some(peer) = self.peer(worker) {
                        peer.sender.close();
                    }
                }
            }
            Err(e) => return self.failed(false, "revocation", &e),
        }
        for _ in 0..16 {
            let logs = Arc::clone(&self.logs);
            match self.write_store(move |tx| dispatch::reconcile_revoked(tx, now, Some(&logs))) {
                Ok(swept) => {
                    let (done, failed) = (swept.done, swept.failed);
                    self.stats
                        .abandoned
                        .fetch_add(done as u64, Ordering::Relaxed);
                    self.swept("revocation", swept);
                    if done == 0 {
                        // An attempt that could not be settled keeps the stamp stale, so the next pass tries it again.
                        if failed == 0 {
                            *self.revocations.lock().unwrap_or_else(|p| p.into_inner()) = stamp;
                        }
                        return;
                    }
                }
                Err(e) => return self.failed(false, "revocation", &e),
            }
        }
    }

    pub(super) fn dispatch_loop(&self) {
        let bell = Arc::clone(&self.bell);
        let wake: Arc<Wake> = Arc::new(move || bell.changed());
        self.store.changes().watch(&wake);
        let mut rest = RECONCILE_INTERVAL;
        loop {
            self.bell.wait(Instant::now(), rest);
            if self.stop.load(Ordering::Acquire) {
                return;
            }
            // Before the pass, so that a commit it does not see ends the rest.
            self.store.changes().arm();
            let faults = self.faults();
            let told = self.dispatch_pass();
            self.stats.passes.fetch_add(1, Ordering::Relaxed);
            rest = if told && self.faults() == faults {
                self.time_to_next_pass()
            } else {
                RECONCILE_INTERVAL
            };
        }
    }

    fn faults(&self) -> u64 {
        let stats = &self.stats;
        stats.sweep_errors.load(Ordering::Relaxed) + stats.placement_errors.load(Ordering::Relaxed)
    }

    /// How long the dispatcher may rest while nothing changes.
    fn time_to_next_pass(&self) -> Duration {
        if !self.deferred_attempts().is_empty() {
            return RECONCILE_INTERVAL;
        }
        let next = self.store.read(|c| {
            Ok(if dispatch::any_in_motion(c)? {
                None
            } else {
                Some(approvals::next_due(c)?)
            })
        });
        match next {
            Ok(Some(None)) => DISPATCH_REST,
            Ok(Some(Some(due))) if due > UnixMillis::steady() => {
                let left = due.0.saturating_sub(UnixMillis::steady().0).max(1);
                Duration::from_millis(left.unsigned_abs()).min(DISPATCH_REST)
            }
            _ => RECONCILE_INTERVAL,
        }
    }
}
