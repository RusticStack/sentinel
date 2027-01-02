use std::time::Instant;

use sentinel_core::{AttemptId, Fence, UnixMillis};

use super::Reporter;
use crate::session::messages::{ArtifactCode, Capacity, JobContext, Offer, RunnerLeaseWire};

pub trait Executor: Send + Sync {
    /// Whether this worker can run anything now. While it cannot, its session states no capacity, so the
    /// controller places nothing here; a change of the answer ends the session and the next one states it.
    fn ready(&self) -> bool {
        true
    }
    /// What of the capabilities the worker was started with it cannot do now. A change ends the session as well.
    fn unable(&self) -> sentinel_protocol::negotiate::Capabilities {
        sentinel_protocol::negotiate::Capabilities(0)
    }
    /// What jobs that the controller counts no longer still take of this machine. The session that begins states the rest
    /// as its capacity.
    fn withhold(&self) -> Capacity {
        Capacity::default()
    }
    /// Whether [`Executor::withhold`] would answer something else now. It ends the session, and the next one states it.
    fn withholds_otherwise(&self) -> bool {
        false
    }
    fn accepted(&self, _attempt: AttemptId) {}
    fn offered(&self, offer: &Offer) -> bool;
    fn stop(&self, attempt: AttemptId);
    fn cancel(&self, attempt: AttemptId);
    fn held(&self) -> Vec<AttemptId>;
    fn renewed(&self, until: UnixMillis);
    fn renewed_at(&self, until: UnixMillis, _sent: Instant) {
        self.renewed(until);
    }
    fn attached(&self, reporter: Reporter);
    fn detached(&self);
    fn spec(&self, attempt: AttemptId, context: JobContext, bytes: Vec<u8>);
    fn spec_with_secrets(
        &self,
        attempt: AttemptId,
        context: JobContext,
        bytes: Vec<u8>,
        secrets: sentinel_protocol::secrets::DeliveryBundle,
    ) {
        if secrets.is_empty() {
            self.spec(attempt, context, bytes);
        } else {
            self.no_spec(attempt);
        }
    }
    fn fence_of(&self, _attempt: AttemptId) -> Option<Fence> {
        None
    }
    /// Whether this machine can host one ephemeral runner of that class. A worker that does not answer
    /// refuses, so a controller that offered the class to the wrong machine loses nothing.
    fn runner_offered(&self, _lease: &RunnerLeaseWire) -> bool {
        false
    }
    /// The configuration of a lease this worker accepted. It is a credential: it is used to start the
    /// runner and wiped afterwards, and it is never written to a log, a workspace or an environment.
    fn runner_config(&self, _lease: [u8; 16], _config: Vec<u8>) {}
    /// A lease the controller ends: the runner stops, its sandbox goes, and `Reporter::runner_ended` says so.
    fn runner_stopped(&self, _lease: [u8; 16]) {}
    /// Every runner lease this worker holds, or nothing when it serves no runner mode.
    fn runner_held(&self) -> Option<Vec<[u8; 16]>> {
        None
    }
    fn no_spec(&self, attempt: AttemptId);
    fn bulk_detached(&self) {}
    fn log_acked(&self, attempt: AttemptId, through: u64);
    fn log_refused(&self, attempt: AttemptId);
    fn log_ended(&self, _attempt: AttemptId) {}
    fn artifact_granted(&self, _attempt: AttemptId, _name: &str) {}
    fn artifact_verdict(&self, _attempt: AttemptId, _name: &str, _code: ArtifactCode) {}
    fn artifact_held(&self, _attempt: AttemptId, _name: &str, _held: &[u32]) {}
    fn availability(&self) -> Option<(u64, sentinel_protocol::negotiate::Availability)> {
        None
    }
    /// The scratch disk this host can offer jobs right now, when the worker measures it itself (an operator's
    /// `disk_bytes` is a fixed statement and returns `None`). Measured on the file system, it already excludes
    /// whatever any identity on the host keeps there: workspaces, caches, mirrors, images and spools.
    fn disk_room(&self) -> Option<u64> {
        None
    }
    fn prefetch(&self, _images: &[String]) {}
    /// Whether other people can get root on this machine. It is told before the first offer of a session and again when
    /// it changes.
    fn exposed(&self, _exposed: bool) {}
    /// The image of this worker's Windows jobs, if it has one.
    fn windows_image(&self) -> Option<sentinel_protocol::windows::Image> {
        None
    }
    /// The platform's administrator has this image activated. The key is wiped when this is done with it.
    fn activate_windows(
        &self,
        _image: String,
        _edition: String,
        _key: sentinel_protocol::secrets::SecretBytes,
    ) {
    }
    /// The controller wants this worker to run that version. Nothing runs here any more.
    fn update(&self, _request: sentinel_protocol::update::Request) {}
    /// How the last update ended, if not with the new release.
    fn update_ended(&self) -> Option<sentinel_protocol::update::Ended> {
        None
    }
}
