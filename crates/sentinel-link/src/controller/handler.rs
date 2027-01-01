//! What the controller does with each message of a worker.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc::Receiver,
    },
    thread,
};

use sentinel_cache::remote::{Need, OFFER_BUDGET, Pace, Upload};
use sentinel_core::{AttemptId, Event, Fence, JobId, RunId, RunnerLeaseId, UnixMillis, WorkerId};
use sentinel_protocol::{
    limits::{MAX_ARTIFACT_BYTES, MAX_ARTIFACT_ENTRIES},
    logs::Frame,
    negotiate::{CACHE_CREDIT, FETCH_CREDIT, Profile},
};
use sentinel_store::{
    artifacts, classes, dispatch, objects, retention, updates, windows_images, workers,
};

use super::{
    Inner,
    deferred::Deferred,
    publishing::{Captured, InFlight, OpenFile, Planned, lease_holder, quota_refusal},
    specs::{SpecRequest, Submitted},
};
use crate::{
    Error, Result,
    session::{
        self, ArtifactCode, ArtifactReply, Beat, Capacity, LogVerdict, Sender, SessionHandler,
        TransportStats,
    },
};

pub const OFFER_WINDOW_MS: i64 = 10 * 60 * 1000;

impl Inner {
    fn cache_authorize(
        &self,
        worker: WorkerId,
        attempt: [u8; 16],
        (tenant, repo, trust): ([u8; 16], [u8; 16], u8),
        released_since: Option<UnixMillis>,
    ) -> Option<std::path::PathBuf> {
        let root = self
            .remote_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let authorized = root.is_some()
            && AttemptId::from_bytes(attempt).is_ok_and(|attempt| {
                self.store
                    .read(|c| dispatch::cache_scope(c, worker, attempt, released_since))
                    .is_ok_and(|(job_tenant, job_repo, job_trust)| {
                        *job_tenant.as_bytes() == tenant
                            && *job_repo.as_bytes() == repo
                            && sentinel_protocol::cache::Trust::from_u8(trust)
                                .is_some_and(|t| job_trust.admits(t))
                    })
            });
        if !authorized {
            self.stats.cache_denied.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        root
    }

    fn holds(&self, worker: WorkerId, attempt: AttemptId) -> bool {
        self.store
            .read(|c| dispatch::is_held(c, worker, attempt))
            .unwrap_or(false)
    }

    fn log_scope(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
    ) -> std::result::Result<Option<(RunId, JobId)>, ()> {
        let Some(peer) = self.peer(worker) else {
            return Ok(None);
        };
        if let Some(scope) = peer
            .logging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&attempt)
        {
            return Ok(Some(*scope));
        }
        let scope = match self.store.read(|c| {
            let tx = c.unchecked_transaction()?;
            dispatch::attempt_log_scope(&tx, worker, attempt)
        }) {
            Ok(scope) => scope,
            Err(sentinel_store::Error::NotFound) => return Ok(None),
            Err(_) => return Err(()),
        };
        peer.logging
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(attempt, scope);
        Ok(Some(scope))
    }

    pub(super) fn log_has_end(&self, worker: WorkerId, attempt: AttemptId) -> bool {
        match self.log_scope(worker, attempt) {
            Ok(Some((run, job))) => self.logs.has_end(run, job, attempt),
            _ => false,
        }
    }

    /// Lets go of what is kept in memory and staged for attempts that have ended. On a thread of its own: it waits for an
    /// upload that is just being synced, and dispatch must not.
    ///
    /// Their logs stay open: a connection may hold lines it has yet to sync and acknowledge. The end of a log closes it,
    /// and `LogStore::close_idle` one whose end never comes.
    pub(super) fn release_loop(&self, ends: &Receiver<(WorkerId, AttemptId)>) {
        for (worker, attempt) in ends {
            self.cancel_publication(attempt);
            if let Some(peer) = self.peer(worker) {
                peer.logging
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&attempt);
            }
        }
    }
}

/// The answer to a worker that asks again about an artifact that is recorded: the session that should have told it ended
/// first. A row never changes.
fn already(state: artifacts::State) -> ArtifactCode {
    match state {
        artifacts::State::Captured => ArtifactCode::Stored,
        artifacts::State::Absent => ArtifactCode::Absent,
        artifacts::State::Failed => ArtifactCode::CaptureFailed,
    }
}

impl SessionHandler for Inner {
    fn spec_requested(&self, worker: WorkerId, attempt: AttemptId, sender: Sender) {
        let request = SpecRequest {
            worker,
            attempt,
            sender,
        };
        if self.specs.submit((worker, attempt), request) == Submitted::Start {
            let me = self.me.get().and_then(std::sync::Weak::upgrade);
            let spawned = me.is_some_and(|me| {
                thread::Builder::new()
                    .name("sentinel-source".into())
                    .spawn(move || me.resolve_specs())
                    .is_ok()
            });
            if !spawned {
                self.specs.not_started();
            }
        }
    }
    fn ping(&self, worker: WorkerId, held: &[AttemptId]) -> Result<Beat> {
        // Before the leases: what is not here any more has reached them.
        let waiting = self.deferred_attempts();
        let renewed = dispatch::renew(
            &self.store,
            worker,
            held,
            &waiting,
            dispatch::DEFAULT_LEASE_MS,
            UnixMillis::steady(),
        )
        .map_err(|_| Error::Internal("lease renewal"))?;
        Ok(Beat {
            lease_until: renewed.until,
            stop: renewed.stop,
            unnamed: renewed.unnamed,
        })
    }

    fn beat(
        &self,
        worker: WorkerId,
        held: &[AttemptId],
        unnamed: Vec<AttemptId>,
    ) -> Vec<AttemptId> {
        let wall = UnixMillis::now();
        let peer = self.peer(worker);
        let seen = peer.as_ref().is_some_and(|p| {
            let last = p.seen_recorded_ms.load(Ordering::Relaxed);
            wall.0.saturating_sub(last) >= workers::SEEN_RECORD_INTERVAL_MS
        });
        if seen || !unnamed.is_empty() {
            let written = self.write(move |tx| {
                if seen {
                    workers::seen(tx, worker, wall)?;
                }
                dispatch::free_unnamed(tx, &unnamed, UnixMillis::steady())
            });
            // What failed is left to the next beat.
            if let Ok(freed) = written {
                if freed > 0 {
                    self.wake();
                }
                if seen && let Some(peer) = &peer {
                    peer.seen_recorded_ms.store(wall.0, Ordering::Relaxed);
                }
            }
        }
        if let Some(peer) = &peer {
            if peer.declined.swap(false, Ordering::AcqRel) {
                self.wake();
            }
            let unstated = peer.unstated().take();
            if let Some((profile, capacity)) = unstated {
                let _ = self.profiled(worker, &profile, capacity);
            }
        }
        if held.is_empty() {
            return Vec::new();
        }
        self.store
            .read(|c| dispatch::cancel_requested(c, worker, held))
            .unwrap_or_default()
    }

    fn arrived(&self, attempt: AttemptId) {
        self.arrivals(|queue| queue.arrived(attempt));
    }

    fn handled(&self, attempt: AttemptId) {
        self.arrivals(|queue| queue.handled(attempt));
    }

    fn waiting_bytes(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.waiting_bytes)
    }

    fn acknowledged(&self, worker: WorkerId, attempt: AttemptId, fence: Fence) {
        self.receive(worker, attempt, fence, Deferred::Ack);
    }

    fn reported(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) {
        self.receive(
            worker,
            attempt,
            fence,
            Deferred::Report {
                event,
                summary: summary.map(Arc::new),
            },
        );
    }

    fn verdict(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) {
        let summary = summary.map(Arc::new);
        let what = Deferred::Verdict { event, summary };
        self.receive(worker, attempt, fence, what);
    }

    fn settled(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        settlement: Option<Vec<u8>>,
    ) {
        let settlement = settlement.map(Arc::new);
        self.receive(worker, attempt, fence, Deferred::Settled { settlement });
    }

    fn windows_image(&self, worker: WorkerId, image: sentinel_protocol::windows::Image) {
        let _ = self.write(move |tx| windows_images::said(tx, worker, &image, UnixMillis::now()));
    }

    fn update_ended(&self, worker: WorkerId, ended: sentinel_protocol::update::Ended) {
        let _ = self.write(move |tx| {
            updates::worker_failed(
                tx,
                worker,
                ended.number,
                &ended.reason,
                UnixMillis::steady(),
            )
        });
    }

    fn abandoned(&self, worker: WorkerId, attempt: AttemptId, fence: Fence) {
        let ended = self.log_has_end(worker, attempt);
        let settled = self.write(move |tx| {
            let state = dispatch::abandon(tx, worker, attempt, fence, UnixMillis::steady(), None)?;
            if ended {
                dispatch::log_ended(tx, attempt)?;
            }
            Ok(state)
        });
        if settled.is_ok() {
            self.stats.abandoned.fetch_add(1, Ordering::Relaxed);
            self.wake();
        } else {
            self.stats.stale_reports.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn runner_acked(&self, worker: WorkerId, lease: RunnerLeaseId, accepted: bool) {
        Inner::runner_acked(self, worker, lease, accepted);
    }

    fn runner_ended(&self, worker: WorkerId, lease: RunnerLeaseId) {
        Inner::runner_ended(self, worker, lease);
    }

    fn runner_held(&self, worker: WorkerId, leases: &[RunnerLeaseId]) {
        Inner::runner_held(self, worker, leases);
    }

    fn profiled(&self, worker: WorkerId, profile: &Profile, stated: Capacity) -> Result<()> {
        let capacity = dispatch::Capacity {
            cpu_millis: i64::try_from(stated.cpu_millis)
                .map_err(|_| Error::Protocol("capacity"))?,
            memory_bytes: i64::try_from(stated.memory_bytes)
                .map_err(|_| Error::Protocol("capacity"))?,
            disk_bytes: i64::try_from(profile.disk_bytes)
                .map_err(|_| Error::Protocol("profile disk"))?,
        };
        let mut lasting = profile.clone();
        lasting.availability.load_ns = 0;
        let labels = profile.labels.clone();
        let images = profile.availability.images.clone();
        let host_id = (profile.host_id != [0u8; 16]).then_some(profile.host_id);
        let cache_bytes = (profile.availability.cache_bytes != 0)
            .then(|| i64::try_from(profile.availability.cache_bytes).unwrap_or(i64::MAX));
        let load_ns = (profile.availability.load_ns != 0)
            .then(|| i64::try_from(profile.availability.load_ns).unwrap_or(i64::MAX));
        let peer = self.peer(worker);
        if let Some(peer) = &peer {
            peer.disk_bytes
                .store(capacity.disk_bytes, Ordering::Relaxed);
            peer.load_ns.store(load_ns.unwrap_or(0), Ordering::Relaxed);
            peer.cache_bytes
                .store(cache_bytes.unwrap_or(0), Ordering::Relaxed);
            peer.missing_images
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone_from(&profile.availability.missing_images);
            // The store scopes the stated machine by architecture when it records it; the placement key
            // must be the same value, so it is scoped here too.
            *peer.host.lock().unwrap_or_else(|p| p.into_inner()) =
                host_id.map(|h| dispatch::scope_host(&h, peer.arch.as_str()));
            // A candidate before the store write, never after it: a round that ranks this session then
            // always has the machine and the load it stated, and hard admission reading a profile one
            // write behind delays a placement instead of ranking the machine wrong. Set after the write
            // instead, a round could see the committed profile in the store while a preempted session
            // thread had not yet published it here, and rank the machine as idle one of its own.
            peer.profiled.store(true, Ordering::Release);
            // The load of a busy machine changes with every beat. It only orders the workers, and placement has it now.
            if peer.stated().as_ref() == Some(&lasting) {
                return Ok(());
            }
        }
        let written = self.write_store(move |tx| {
            dispatch::report_capacity(tx, worker, capacity)?;
            dispatch::report_profile(
                tx,
                worker,
                &dispatch::ReportedProfile {
                    labels: &labels,
                    host_id,
                    avail_images: &images,
                    cache_bytes,
                    load_ns,
                },
            )
        });
        match (written, &peer) {
            (Ok(_), Some(peer)) => {
                *peer.stated() = Some(lasting);
                *peer.unstated() = None;
            }
            (Ok(_), None) => {}
            // The next beat tries again. Ending the session for it would cost its jobs their leases.
            (Err(e), Some(peer)) if e.is_transient() => {
                *peer.unstated() = Some((profile.clone(), stated));
                return Ok(());
            }
            (Err(_), _) => return Err(Error::Internal("profile write")),
        }
        self.wake();
        Ok(())
    }

    fn transport(&self, worker: WorkerId, stats: &TransportStats) {
        if let Some(peer) = self.peer(worker) {
            *peer.transport.lock().unwrap_or_else(|p| p.into_inner()) = Some(stats.clone());
        }
    }

    /// The artifact a job this attempt needs published, as its own manifest states it: the same entries, digests
    /// and retention the publication decided, so a handoff makes no second copy of anything.
    fn handoff_need(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        from: &str,
        artifact: &str,
    ) -> std::result::Result<session::HandoffPlan, sentinel_protocol::handoff::Refusal> {
        use sentinel_protocol::handoff::Refusal;
        let (tenant, entries) = self
            .store
            .read(|conn| {
                let source = dispatch::handoff_source(
                    conn,
                    worker,
                    attempt,
                    from,
                    artifact,
                    UnixMillis::now(),
                )?;
                let manifest = self.objects.manifest(
                    conn,
                    source.tenant,
                    sentinel_store::objects::Kind::Artifact,
                    &source.manifest,
                    Some(source.version),
                )?;
                Ok((source.tenant, manifest.entries))
            })
            .map_err(|e| match e {
                sentinel_store::Error::Forbidden => Refusal::Denied,
                sentinel_store::Error::NotFound => Refusal::Absent,
                _ => Refusal::Unavailable,
            })?;
        let mut bytes = 0u64;
        let mut planned = Vec::with_capacity(entries.len());
        for entry in &entries {
            if entry.path.len() > sentinel_protocol::limits::MAX_ARTIFACT_PATH_BYTES {
                return Err(Refusal::Unavailable);
            }
            bytes = bytes.saturating_add(entry.len);
            planned.push(sentinel_protocol::handoff::Entry {
                path: entry.path.clone(),
                len: entry.len,
                digest: *entry.digest.as_bytes(),
                mode: entry.mode,
            });
        }
        if planned.len() > sentinel_protocol::handoff::MAX_ENTRIES
            || bytes > sentinel_protocol::handoff::MAX_BYTES
        {
            return Err(Refusal::Unavailable);
        }
        let objects = Arc::clone(&self.objects);
        Ok(session::HandoffPlan {
            entries: planned,
            bytes,
            open: Box::new(move |entry| {
                objects
                    .open_entry(
                        tenant,
                        sentinel_store::objects::Digest::from_bytes(entry.digest),
                    )
                    .map(|reader| Box::new(reader) as Box<dyn std::io::Read + Send>)
                    .map_err(|_| std::io::Error::other("entry unavailable"))
            }),
        })
    }

    fn cache_need(&self, worker: WorkerId, need: &Need) -> Option<session::CacheSource> {
        let root = self.cache_authorize(
            worker,
            need.attempt,
            (need.tenant, need.repo, need.trust),
            None,
        )?;
        let served = need.stored(&root).is_some();
        self.demand
            .asked(worker, need, served, UnixMillis::steady());
        let credited = self
            .peer(worker)
            .is_some_and(|peer| peer.protocol >= FETCH_CREDIT);
        Some(session::CacheSource { root, credited })
    }

    fn cache_offer(&self, worker: WorkerId, upload: &Upload) -> Option<std::path::PathBuf> {
        let since = UnixMillis(UnixMillis::steady().0 - OFFER_WINDOW_MS);
        let root = self.cache_authorize(
            worker,
            upload.attempt,
            (upload.tenant, upload.repo, upload.trust),
            Some(since),
        )?;
        let paced = self
            .peer(worker)
            .is_some_and(|peer| peer.protocol >= CACHE_CREDIT);
        if !paced {
            return None;
        }
        // Refused as too large before anything is written, so it takes nothing of what may be copied.
        if self.pace.takes(upload.total) > OFFER_BUDGET {
            return Some(root);
        }
        let now = UnixMillis::steady();
        let lacking = self.demand.lacking(worker, upload, now);
        let wanted = !lacking.is_empty()
            && upload.stored(&root) != Some(upload.total)
            && self
                .store
                .read(|c| {
                    for other in &lacking {
                        if workers::awaited(c, *other, UnixMillis::now())? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                })
                .unwrap_or(false);
        (wanted && self.demand.due(upload, now)).then_some(root)
    }

    fn cache_pace(&self) -> Arc<Pace> {
        Arc::clone(&self.pace)
    }

    fn cache_budget(&self) -> u64 {
        self.remote_budget.load(Ordering::Relaxed)
    }

    fn log(&self, worker: WorkerId, attempt: AttemptId, frame: Frame) -> LogVerdict {
        let (run, job) = match self.log_scope(worker, attempt) {
            Ok(Some(scope)) => scope,
            Ok(None) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                return LogVerdict::Refused;
            }
            Err(()) => return LogVerdict::Retry,
        };
        match self.logs.append_deferred(run, job, attempt, &frame) {
            Ok(sentinel_store::logs::Appended::Stored { through }) => {
                self.stats.log_frames.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Stored(through)
            }
            Ok(sentinel_store::logs::Appended::Duplicate { through }) => {
                self.stats.log_frames.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Acked(through)
            }
            // Gone for good and declared as a gap: the worker must not send it again, nor fail its job for it.
            Ok(sentinel_store::logs::Appended::Dropped { through }) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Stored(through)
            }
            // A log no retry can repair refuses that one attempt; answering `Retry` would close the session, and
            // every other job of the worker with it, each time the frame came back.
            Err(
                sentinel_store::Error::Conflict
                | sentinel_store::Error::InvalidInput(_)
                | sentinel_store::Error::Corrupt(_),
            ) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Refused
            }
            Err(_) => LogVerdict::Retry,
        }
    }

    fn log_sync(&self, _worker: WorkerId, attempt: AttemptId, through: u64) -> bool {
        self.logs.sync(attempt).is_ok_and(|last| last >= through)
    }

    fn log_end(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        last_seq: u64,
        gaps: &[(u64, u64)],
    ) -> LogVerdict {
        let (run, job) = match self.log_scope(worker, attempt) {
            Ok(Some(scope)) => scope,
            Ok(None) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                return LogVerdict::Refused;
            }
            Err(()) => return LogVerdict::Retry,
        };
        match self.logs.finish(run, job, attempt, last_seq, gaps) {
            Ok(()) => {
                // Answered only once this committed: the worker drops its copy of the log on the acknowledgement.
                if self
                    .write(move |tx| dispatch::log_ended(tx, attempt))
                    .is_err()
                {
                    return LogVerdict::Retry;
                }
                if let Some(peer) = self.peer(worker) {
                    peer.logging
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&attempt);
                }
                LogVerdict::Acked(last_seq)
            }
            Err(
                sentinel_store::Error::Conflict
                | sentinel_store::Error::InvalidInput(_)
                | sentinel_store::Error::Corrupt(_),
            ) => {
                self.stats.log_refused.fetch_add(1, Ordering::Relaxed);
                LogVerdict::Refused
            }
            Err(_) => LogVerdict::Retry,
        }
    }

    fn declined(&self, worker: WorkerId, attempt: AttemptId, fence: Fence) {
        // Before the job is in the queue again, or it would be offered to the same worker at once.
        if let Some(peer) = self.peer(worker) {
            peer.declined.store(true, Ordering::Release);
        }
        self.receive(worker, attempt, fence, Deferred::Decline);
    }

    fn artifact_begin(&self, worker: WorkerId, attempt: AttemptId, name: &str) -> ArtifactReply {
        use crate::session::ArtifactReply::Verdict;
        if !self.holds(worker, attempt) {
            return Verdict(ArtifactCode::Stale);
        }
        let deployment = self.objects.deployment();
        let scope = self.store.read(|c| {
            let tx = c.unchecked_transaction()?;
            let (tenant, run, job, index) = dispatch::attempt_scope(&tx, worker, attempt)?;
            let spec = dispatch::spec_bytes(&tx, worker, attempt)?;
            let recorded = artifacts::state(&tx, attempt, name)?;
            let committed = artifacts::run_bytes(&tx, tenant, run)?;
            let repo_full = matches!(
                retention::check_run_repo(&tx, &deployment, tenant, run, 1),
                Err(sentinel_store::Error::QuotaExceeded)
            );
            // The tenant's own hard threshold, before the run's: a tenant that has no room for one more byte
            // refuses the artifact here, so a job that cannot store its output does not stream it first.
            let tenant_full =
                retention::standing(&tx, &deployment, tenant)?.state == retention::State::Hard;
            Ok((
                tenant,
                run,
                job,
                index,
                spec,
                recorded,
                committed,
                repo_full,
                tenant_full,
            ))
        });
        let Ok((tenant, run, job, index, spec, recorded, committed, repo_full, tenant_full)) =
            scope
        else {
            return Verdict(ArtifactCode::Stale);
        };
        if let Some(state) = recorded {
            return Verdict(already(state));
        }
        if tenant_full {
            self.evict_remote_cache(tenant);
            return Verdict(ArtifactCode::QuotaExceeded);
        }
        let Some(decl) = declaration(&spec, index, name) else {
            return Verdict(ArtifactCode::NotDeclared);
        };
        // One at a time per attempt: a worker that begins the next has given up on the one before it, which it may
        // have lost with a connection this side has not yet seen end.
        self.cancel_publication(attempt);
        if committed.saturating_add(self.publications.charged(run)) >= deployment.run_artifact_bytes
            || repo_full
            || self.objects.admission().is_some_and(|a| !a.is_open())
        {
            return Verdict(ArtifactCode::TooLarge);
        }
        ArtifactReply::Grant(self.publications.open(
            attempt,
            InFlight {
                grant: 0,
                tenant,
                run,
                job,
                name: name.to_string(),
                retain_secs: decl.retain_secs,
                class: decl.class.clone(),
                done: Vec::new(),
                accounted: 0,
                offered_bytes: 0,
                sending: 0,
                last_path: String::new(),
                file: None,
                offer_closed: false,
                settled: false,
            },
        ))
    }

    fn artifact_dropped(&self, _worker: WorkerId, attempt: AttemptId, grant: u64) {
        if let Some(publication) = self.publications.get(attempt, grant) {
            self.cancel(attempt, &publication);
        }
    }

    fn artifact_offer(
        &self,
        _worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        name: &str,
        entries: &[session::Offered],
        last: bool,
    ) -> session::ArtifactOfferReply {
        use session::ArtifactOfferReply::{Held, Verdict};
        let Some(publication) = self.publications.get(attempt, grant) else {
            return Verdict(ArtifactCode::Stale);
        };
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return Verdict(ArtifactCode::Stale);
        }
        if f.name != name || f.offer_closed || f.file.is_some() {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        if session::Offered::invalid(entries, &f.last_path).is_some()
            || f.done.len().saturating_add(entries.len()) > MAX_ARTIFACT_ENTRIES
        {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        let offered = f
            .offered_bytes
            .saturating_add(entries.iter().map(|e| e.len).sum::<u64>());
        if offered > MAX_ARTIFACT_BYTES {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::TooLarge));
        }
        f.done.extend(entries.iter().map(|entry| Planned {
            path: entry.path.clone(),
            mode: entry.mode & crate::session::ARTIFACT_MODE_BITS,
            len: entry.len,
            digest: objects::Digest::from_bytes(entry.digest),
            body: Captured::Pending,
        }));
        if let Some(entry) = entries.last() {
            f.last_path.clone_from(&entry.path);
        }
        f.offered_bytes = offered;
        if !last {
            return Held(Vec::new());
        }
        f.offer_closed = true;
        let Ok(held) = self.lease_held(f, attempt) else {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::Store));
        };
        for index in &held {
            f.done[*index as usize].body = Captured::Held;
        }
        f.next_pending();
        let missing: u64 = f
            .done
            .iter()
            .filter(|p| matches!(p.body, Captured::Pending))
            .map(|p| p.len)
            .sum();
        // The run budget is the artifact's logical size; only the bytes that will actually be staged need room.
        let fits = missing == 0
            || self
                .objects
                .admission()
                .is_none_or(|a| a.check(missing).is_ok());
        if !fits {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::TooLarge));
        }
        let run = f.run;
        let charged = f.offered_bytes;
        let committed = self
            .store
            .read(|c| artifacts::run_bytes(c, f.tenant, run))
            .unwrap_or(u64::MAX);
        let limit = self.objects.deployment().run_artifact_bytes;
        if !self.publications.charge(run, charged, committed, limit) {
            return Verdict(self.artifact_fail(f, attempt, ArtifactCode::TooLarge));
        }
        f.accounted += charged;
        Held(held)
    }

    fn artifact_file(
        &self,
        _worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        path: &str,
        len: u64,
        mode: u32,
    ) -> Option<ArtifactCode> {
        let Some(publication) = self.publications.get(attempt, grant) else {
            return Some(ArtifactCode::Stale);
        };
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return Some(ArtifactCode::Stale);
        }
        if f.file.is_some() || !objects::valid_entry_path(path) {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        let mode = mode & crate::session::ARTIFACT_MODE_BITS;
        // The offer has promised exactly these entries in this order, and its size is charged.
        let offered = f.offer_closed
            && f.done.get(f.sending).is_some_and(|planned| {
                planned.path == path
                    && planned.len == len
                    && planned.mode == mode
                    && matches!(planned.body, Captured::Pending)
            });
        if !offered {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        let staging = match self.objects.stage_begin(f.tenant, len) {
            Ok(staging) => staging,
            Err(_) => return Some(self.artifact_fail(f, attempt, ArtifactCode::Store)),
        };
        let file = OpenFile {
            declared: len,
            next_seq: 0,
            staging,
        };
        if len == 0 {
            match self.objects.stage_seal(f.tenant, file.staging, 0) {
                Ok(staged) => {
                    f.done[f.sending].body = Captured::Sent(staged);
                    f.next_pending();
                }
                Err(_) => return Some(self.artifact_fail(f, attempt, ArtifactCode::Store)),
            }
        } else {
            f.file = Some(file);
        }
        None
    }

    fn artifact_data(
        &self,
        _worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        seq: u32,
        bytes: &[u8],
    ) -> Option<ArtifactCode> {
        let Some(publication) = self.publications.get(attempt, grant) else {
            return Some(ArtifactCode::Stale);
        };
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return Some(ArtifactCode::Stale);
        }
        let Some(file) = f.file.as_mut() else {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        };
        if file.next_seq != seq
            || file.staging.written().saturating_add(bytes.len() as u64) > file.declared
        {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
        }
        if self.objects.stage_write(&mut file.staging, bytes).is_err() {
            return Some(self.artifact_fail(f, attempt, ArtifactCode::Store));
        }
        file.next_seq += 1;
        if file.staging.written() == file.declared {
            let file = f.file.take().expect("open file checked");
            let staged = match self
                .objects
                .stage_seal(f.tenant, file.staging, file.declared)
            {
                Ok(staged) => staged,
                Err(_) => return Some(self.artifact_fail(f, attempt, ArtifactCode::Store)),
            };
            let index = f.sending;
            // The digest is verified against the offer, so a body that is not what the worker promised is
            // refused before any manifest can reference it.
            if f.done[index].digest != staged.digest() {
                f.done[index].body = Captured::Sent(staged);
                return Some(self.artifact_fail(f, attempt, ArtifactCode::Invalid));
            }
            f.done[index].body = Captured::Sent(staged);
            f.next_pending();
        }
        None
    }

    fn artifact_end(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        grant: u64,
        name: &str,
    ) -> ArtifactCode {
        let Some(publication) = self.publications.get(attempt, grant) else {
            return ArtifactCode::Stale;
        };
        // Checked once, at the commit, rather than on every chunk: an upload may begin within its attempt's lease
        // and finish after the attempt was released by a cancel, a lease loss, an abandon or a revoked worker. The
        // rows, objects and manifest it staged are nobody's artifact then, so it commits nothing.
        if !self.holds(worker, attempt) {
            let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
            return self.artifact_fail(&mut guard, attempt, ArtifactCode::Stale);
        }
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return ArtifactCode::Stale;
        }
        if f.name != name || !f.offer_closed || f.file.is_some() {
            return self.artifact_fail(f, attempt, ArtifactCode::Invalid);
        }
        // An offered body that never arrived is an incomplete artifact, not a short one.
        if f.done.iter().any(|p| matches!(p.body, Captured::Pending)) {
            return self.artifact_fail(f, attempt, ArtifactCode::Invalid);
        }
        self.settle(attempt, f);
        let holder = lease_holder(attempt, f.grant);
        let done = std::mem::take(&mut f.done);
        let (tenant, run, job, retain_secs) = (f.tenant, f.run, f.job, f.retain_secs);
        let class = f.class.clone();
        let artifact_name = std::mem::take(&mut f.name);
        drop(guard);
        let entries: Vec<objects::Entry> = done
            .iter()
            .map(|planned| objects::Entry {
                path: planned.path.clone(),
                digest: planned.digest,
                len: planned.len,
                mode: planned.mode,
            })
            .collect();
        let manifest = artifacts::manifest_name(job, &artifact_name);
        let retain_until = UnixMillis(
            UnixMillis::now()
                .0
                .saturating_add(retain_secs.saturating_mul(1000) as i64),
        );
        let mut staged: Vec<objects::Staged> = Vec::new();
        let mut leased: Vec<objects::Digest> = Vec::new();
        for planned in done {
            match planned.body {
                Captured::Sent(stage) => staged.push(stage),
                _ => leased.push(planned.digest),
            }
        }
        let objects = Arc::clone(&self.objects);
        let bytes = entries.iter().map(|e| e.len).sum::<u64>();
        let count = entries.len() as u64;
        let deployment = self.objects.deployment();
        // At the hard threshold the tenant's caches give way first, before the publication is answered: the
        // eviction runs outside the writer transaction, so a slow store can never hold up the single writer. The
        // state is read once here and checked again in the transaction, which is what decides.
        if matches!(
            self.store
                .read(|c| Ok(retention::standing(c, &deployment, tenant)?.state)),
            Ok(retention::State::Hard)
        ) {
            self.evict_remote_cache(tenant);
        }
        let Ok(manifest) =
            self.objects
                .stage_manifest(tenant, objects::Kind::Artifact, &manifest, &entries)
        else {
            return ArtifactCode::Store;
        };
        // One transaction: a crash mid-commit leaves only adoptable orphans; the stages stay pinned until it ends.
        self.write(move |tx| {
            for digest in &leased {
                objects.release_lease(tx, tenant, *digest, &holder)?;
            }
            // The repository quota binds at commit, not only when the artifact begins: the
            // begin check cannot know the size, and the single writer makes this one exact.
            let standing = retention::standing(tx, &deployment, tenant)?;
            if standing.used.saturating_add(bytes) > standing.hard_bytes && standing.hard_bytes > 0
            {
                for s in staged {
                    objects.discard(tx, s)?;
                }
                artifacts::record_refused(
                    tx,
                    tenant,
                    run,
                    job,
                    attempt,
                    &artifact_name,
                    class.as_deref(),
                    &quota_refusal(&standing, &classes::tenant(tx, tenant)?, bytes),
                    retain_until,
                    UnixMillis::now(),
                )?;
                return Ok(ArtifactCode::QuotaExceeded);
            }
            if matches!(
                retention::check_run_repo(tx, &deployment, tenant, run, bytes),
                Err(sentinel_store::Error::QuotaExceeded)
            ) {
                for s in staged {
                    objects.discard(tx, s)?;
                }
                artifacts::record_class(
                    tx,
                    tenant,
                    run,
                    job,
                    attempt,
                    &artifact_name,
                    class.as_deref(),
                    artifacts::State::Failed,
                    None,
                    0,
                    0,
                    retain_until,
                    UnixMillis::now(),
                )?;
                return Ok(ArtifactCode::TooLarge);
            }
            for s in &staged {
                objects.commit(tx, s)?;
            }
            let version = objects.commit_staged_manifest(tx, manifest)?;
            artifacts::record_class(
                tx,
                tenant,
                run,
                job,
                attempt,
                &artifact_name,
                class.as_deref(),
                artifacts::State::Captured,
                Some(version),
                count,
                bytes,
                retain_until,
                UnixMillis::now(),
            )?;
            Ok(ArtifactCode::Stored)
        })
        .inspect(|&code| {
            if code == ArtifactCode::Stored {
                self.stats.artifacts.fetch_add(1, Ordering::Relaxed);
            }
        })
        .unwrap_or(ArtifactCode::Store)
    }

    fn artifact_absent(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        grant: Option<u64>,
        name: &str,
        reason: u8,
    ) -> ArtifactCode {
        let publication = grant.and_then(|grant| self.publications.get(attempt, grant));
        let outcome = if reason == 0 {
            artifacts::State::Absent
        } else {
            artifacts::State::Failed
        };
        // A row is a row: an attempt released since its publication began records neither an absent nor a failed
        // artifact, and what it staged is discarded.
        if !self.holds(worker, attempt) {
            if let Some(publication) = publication {
                let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
                return self.artifact_fail(&mut guard, attempt, ArtifactCode::Stale);
            }
            return ArtifactCode::Stale;
        }
        if let Some(publication) = publication {
            let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
            let f = &mut *guard;
            if !f.settled {
                self.settle(attempt, f);
                self.record_artifact(f, attempt, outcome, None);
                self.discard(attempt, f);
                return if reason == 0 {
                    ArtifactCode::Absent
                } else {
                    ArtifactCode::CaptureFailed
                };
            }
        }
        let scope = self.store.read(|c| {
            let tx = c.unchecked_transaction()?;
            let (tenant, run, job, index) = dispatch::attempt_scope(&tx, worker, attempt)?;
            let spec = dispatch::spec_bytes(&tx, worker, attempt)?;
            let recorded = artifacts::state(&tx, attempt, name)?;
            Ok((tenant, run, job, index, spec, recorded))
        });
        let Ok((tenant, run, job, index, spec, recorded)) = scope else {
            return ArtifactCode::Stale;
        };
        if let Some(state) = recorded {
            return already(state);
        }
        let Some(decl) = declaration(&spec, index, name) else {
            return ArtifactCode::NotDeclared;
        };
        let retain_until = UnixMillis(
            UnixMillis::now()
                .0
                .saturating_add(decl.retain_secs.saturating_mul(1000) as i64),
        );
        let artifact_name = name.to_string();
        let recorded = self.write(move |tx| {
            artifacts::record(
                tx,
                tenant,
                run,
                job,
                attempt,
                &artifact_name,
                outcome,
                None,
                0,
                0,
                retain_until,
                UnixMillis::now(),
            )
        });
        match recorded {
            Ok(_) => {
                if reason == 0 {
                    ArtifactCode::Absent
                } else {
                    ArtifactCode::CaptureFailed
                }
            }
            Err(_) => ArtifactCode::Store,
        }
    }
}

/// What a job may publish under `name`: an artifact it declares, or the summaries its steps wrote.
fn declaration(spec: &[u8], index: u32, name: &str) -> Option<sentinel_pipeline::schema::Artifact> {
    if name == sentinel_protocol::step_summary::ARTIFACT {
        return Some(sentinel_pipeline::schema::Artifact::step_summaries());
    }
    let mut spec = sentinel_pipeline::RunSpec::decode(spec).ok()?;
    let job = spec.pipeline.jobs.get_mut(index as usize)?;
    std::mem::take(&mut job.spec.artifacts)
        .into_iter()
        .find(|artifact| artifact.name == name)
}
