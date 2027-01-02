//! What a session asks of the controller, and how it is answered.

use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicUsize},
};

use sentinel_cache::remote::{Need, Pace, Upload};
use sentinel_core::{AttemptId, Event, Fence, RunnerLeaseId, UnixMillis, WorkerId};
use sentinel_protocol::{logs::Frame, negotiate::Profile};

use crate::{
    Result,
    session::{
        handoff::HandoffPlan,
        messages::{ArtifactCode, Capacity, Offered, TransportStats},
        transport::Sender,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogVerdict {
    Acked(u64),
    /// Not yet durable: the session calls log_sync before acknowledging, so one fsync covers a burst of frames.
    Stored(u64),
    /// For what no resend can repair: the worker stops sending this log. A fault that may pass is `Retry`, which
    /// closes the connection and has the worker send again from its last acknowledgement.
    Refused,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactReply {
    /// Accepted. The number names this publication: the connection hands it back with every later frame, so a frame
    /// of a publication that is over never reaches the attempt's next one.
    Grant(u64),
    Verdict(ArtifactCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactOfferReply {
    /// Accepted: the offered entries of the whole offer whose bytes this tenant already holds, by index.
    Held(Vec<u32>),
    Verdict(ArtifactCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beat {
    pub lease_until: UnixMillis,
    pub stop: Vec<AttemptId>,
    /// Attempts the worker is done with, by not naming them any more, and has not said so.
    pub unnamed: Vec<AttemptId>,
}

/// Where a cache a worker asked for is read from.
pub struct CacheSource {
    pub root: PathBuf,
    /// Whether the worker says how fast it takes it ([`sentinel_protocol::negotiate::FETCH_CREDIT`]).
    pub credited: bool,
}

pub trait SessionHandler: Send + Sync {
    /// The worker is ready for the attempt's context, source, secrets and spec, which the handler sends through
    /// `sender` when it has them, or `NoSpec`.
    fn spec_requested(&self, worker: WorkerId, attempt: AttemptId, sender: Sender);
    /// Renews the leases of what the worker holds. The worker's own clock runs on until this is answered, so it must
    /// not wait for a write. What else a beat brings about is for [`SessionHandler::beat`].
    fn ping(&self, worker: WorkerId, held: &[AttemptId]) -> Result<Beat>;
    /// Follows an answered ping, in the order of the other messages, and answers which of `held` are to be canceled.
    fn beat(
        &self,
        _worker: WorkerId,
        _held: &[AttemptId],
        _unnamed: Vec<AttemptId>,
    ) -> Vec<AttemptId> {
        Vec::new()
    }
    /// What the worker says of its Windows image.
    fn windows_image(&self, _worker: WorkerId, _image: sentinel_protocol::windows::Image) {}
    /// The worker's update ended without the new release.
    fn update_ended(&self, _worker: WorkerId, _ended: sentinel_protocol::update::Ended) {}
    /// A message that says how far the attempt is has arrived, and waits to be handled.
    fn arrived(&self, _attempt: AttemptId) {}
    /// It has been handled, or never will be.
    fn handled(&self, _attempt: AttemptId) {}
    /// What the messages of all workers that wait take together.
    fn waiting_bytes(&self) -> Arc<AtomicUsize> {
        Arc::default()
    }
    fn acknowledged(&self, worker: WorkerId, attempt: AttemptId, fence: Fence);
    fn declined(&self, worker: WorkerId, attempt: AttemptId, fence: Fence);
    fn reported(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    );
    fn log(&self, worker: WorkerId, attempt: AttemptId, frame: Frame) -> LogVerdict;
    /// Whether every frame up to `through` is on the disk.
    fn log_sync(&self, _worker: WorkerId, _attempt: AttemptId, _through: u64) -> bool {
        true
    }
    fn log_end(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _last_seq: u64,
        _gaps: &[(u64, u64)],
    ) -> LogVerdict {
        LogVerdict::Refused
    }
    fn abandoned(&self, worker: WorkerId, attempt: AttemptId, fence: Fence);
    /// The attempt ended, and the worker still holds what it reserved.
    fn verdict(
        &self,
        worker: WorkerId,
        attempt: AttemptId,
        fence: Fence,
        event: Event,
        summary: Option<Vec<u8>>,
    ) {
        self.reported(worker, attempt, fence, event, summary);
    }
    /// The worker is done with an attempt whose verdict it sent.
    fn settled(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _fence: Fence,
        _settlement: Option<Vec<u8>>,
    ) {
    }
    /// The worker's answer to a runner lease: it can host the runner, or it cannot.
    fn runner_acked(&self, _worker: WorkerId, _lease: RunnerLeaseId, _accepted: bool) {}
    /// Nothing of the lease is left on the worker.
    fn runner_ended(&self, _worker: WorkerId, _lease: RunnerLeaseId) {}
    /// Every runner lease the worker holds.
    fn runner_held(&self, _worker: WorkerId, _leases: &[RunnerLeaseId]) {}
    fn artifact_begin(&self, _worker: WorkerId, _attempt: AttemptId, _name: &str) -> ArtifactReply {
        ArtifactReply::Verdict(ArtifactCode::Stale)
    }
    /// A batch of one artifact's offer. Only the batch that says `last` is answered, with the held set of the
    /// whole offer, so a large artifact costs one round trip.
    fn artifact_offer(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _name: &str,
        _entries: &[Offered],
        _last: bool,
    ) -> ArtifactOfferReply {
        ArtifactOfferReply::Verdict(ArtifactCode::Stale)
    }
    fn artifact_file(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _path: &str,
        _len: u64,
        _mode: u32,
    ) -> Option<ArtifactCode> {
        Some(ArtifactCode::Stale)
    }
    fn artifact_data(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _seq: u32,
        _bytes: &[u8],
    ) -> Option<ArtifactCode> {
        Some(ArtifactCode::Stale)
    }
    fn artifact_end(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: u64,
        _name: &str,
    ) -> ArtifactCode {
        ArtifactCode::Stale
    }
    /// The publication's connection ended, or its worker moved on, before it was settled.
    fn artifact_dropped(&self, _worker: WorkerId, _attempt: AttemptId, _grant: u64) {}
    /// `grant` is the publication being given up, `None` for an artifact that was never begun.
    fn artifact_absent(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _grant: Option<u64>,
        _name: &str,
        _reason: u8,
    ) -> ArtifactCode {
        ArtifactCode::Stale
    }
    fn profiled(&self, _worker: WorkerId, _profile: &Profile, _capacity: Capacity) -> Result<()> {
        Ok(())
    }
    fn transport(&self, _worker: WorkerId, _stats: &TransportStats) {}
    /// The need's tenant, repo and trust class must equal the attempt's, and the worker must hold the attempt.
    fn cache_need(&self, _worker: WorkerId, _need: &Need) -> Option<CacheSource> {
        None
    }
    fn cache_offer(&self, _worker: WorkerId, _upload: &Upload) -> Option<PathBuf> {
        None
    }
    /// The store's byte budget: an offer past `remote::max_bundle_bytes` of it is refused before it is staged.
    fn cache_budget(&self) -> u64 {
        sentinel_cache::remote::STORE_BUDGET_BYTES
    }
    /// The one pace of every copy the controller writes.
    fn cache_pace(&self) -> Arc<Pace> {
        Arc::default()
    }
    /// The artifact a job this attempt needs published, ready to stream: its shape and a way to open each entry.
    fn handoff_need(
        &self,
        _worker: WorkerId,
        _attempt: AttemptId,
        _from: &str,
        _artifact: &str,
    ) -> std::result::Result<HandoffPlan, sentinel_protocol::handoff::Refusal> {
        Err(sentinel_protocol::handoff::Refusal::NotDeclared)
    }
}
