//! One artifact on its way from a worker into the object store, until its row is written.

use std::sync::{Arc, Mutex};

use sentinel_core::{AttemptId, RunId, TenantId, UnixMillis};
use sentinel_store::{
    artifacts, classes,
    objects::{self, Objects},
    retention,
};

use super::Inner;
use crate::session::ArtifactCode;

/// The remote store's budget when none is configured: a tenth of the data file system, from 1 GiB up to the
/// maximum every storage budget shares.
/// The refusal an operator reads on the artifact row: what the tenant stores, the line it crossed, the bytes the
/// publication would have added and where the bytes already are. Bounded by `artifacts::MAX_FAILURE_BYTES`.
pub(super) fn quota_refusal(
    standing: &retention::Standing,
    stored: &classes::Classes,
    bytes: u64,
) -> String {
    let mut top = stored.by_name();
    top.sort_unstable_by_key(|(_, held)| std::cmp::Reverse(*held));
    format!(
        "quota_exceeded: {} bytes stored of the {} byte hard threshold ({}% of a {} byte quota),          a {} byte artifact refused; largest classes {}={}, {}={}, {}={}",
        standing.used,
        standing.hard_bytes,
        standing.hard_percent,
        standing.quota_bytes,
        bytes,
        top[0].0,
        top[0].1,
        top[1].0,
        top[1].1,
        top[2].0,
        top[2].1,
    )
}

pub(super) struct OpenFile {
    pub(super) declared: u64,
    pub(super) next_seq: u32,
    pub(super) staging: objects::Staging,
}

/// One file of an in-flight artifact: the shape and digest the worker offered, and where its bytes came from.
pub(super) struct Planned {
    pub(super) path: String,
    pub(super) mode: u32,
    pub(super) len: u64,
    pub(super) digest: objects::Digest,
    pub(super) body: Captured,
}

pub(super) enum Captured {
    /// Offered, body not arrived yet.
    Pending,
    /// The tenant already held these bytes: no body travelled and nothing was staged. A lease keeps the object
    /// from being reclaimed until the publication ends.
    Held,
    /// Staged here from the body the worker sent.
    Sent(objects::Staged),
}

pub(super) struct InFlight {
    pub(super) grant: u64,
    pub(super) tenant: TenantId,
    pub(super) run: RunId,
    pub(super) job: sentinel_core::JobId,
    pub(super) name: String,
    pub(super) retain_secs: u64,
    pub(super) class: Option<String>,
    pub(super) done: Vec<Planned>,
    pub(super) accounted: u64,
    /// Bytes the worker has offered, held ones included: its artifacts' logical size.
    pub(super) offered_bytes: u64,
    /// The entry the next `ArtifactFile` belongs to.
    pub(super) sending: usize,
    pub(super) last_path: String,
    pub(super) file: Option<OpenFile>,
    /// The offer's last batch has been seen; a later batch is refused rather than merged into a settled answer.
    pub(super) offer_closed: bool,
    pub(super) settled: bool,
}

impl InFlight {
    /// The next entry whose body is still to arrive.
    pub(super) fn next_pending(&mut self) {
        while self.sending < self.done.len()
            && !matches!(self.done[self.sending].body, Captured::Pending)
        {
            self.sending += 1;
        }
    }
}

pub(super) type Publication = Arc<Mutex<InFlight>>;

impl Inner {
    pub(super) fn record_artifact(
        &self,
        f: &InFlight,
        attempt: AttemptId,
        state: artifacts::State,
        manifest_version: Option<u64>,
    ) {
        let (tenant, run, job) = (f.tenant, f.run, f.job);
        let name = f.name.clone();
        let class = f.class.clone();
        // Only a captured artifact keeps what it staged; a failed one discards it, so it holds
        // no bytes against the repository's quota.
        let captured = state == artifacts::State::Captured;
        let entries = if captured { f.done.len() as u64 } else { 0 };
        let bytes = if captured {
            f.done.iter().map(|p| p.len).sum::<u64>()
        } else {
            0
        };
        let retain_until = UnixMillis(
            UnixMillis::now()
                .0
                .saturating_add(f.retain_secs.saturating_mul(1000) as i64),
        );
        let _ = self.write(move |tx| {
            artifacts::record_class(
                tx,
                tenant,
                run,
                job,
                attempt,
                &name,
                class.as_deref(),
                state,
                manifest_version,
                entries,
                bytes,
                retain_until,
                UnixMillis::now(),
            )
        });
    }

    pub(super) fn settle(&self, attempt: AttemptId, f: &mut InFlight) {
        if f.settled {
            return;
        }
        f.settled = true;
        self.publications
            .close(attempt, f.grant, f.run, f.accounted);
    }

    /// An attempt that ends or lapses takes its in-flight publication with it. A worker that dies mid-upload never
    /// sends the `ArtifactEnd` that would have settled it, so the staging file, its space charge and the run budget
    /// it held have to go with the attempt: they are nobody's artifact once it is over.
    pub(super) fn cancel_publication(&self, attempt: AttemptId) {
        if let Some(publication) = self.publications.current(attempt) {
            self.cancel(attempt, &publication);
        }
    }

    pub(super) fn cancel(&self, attempt: AttemptId, publication: &Publication) {
        let mut guard = publication.lock().unwrap_or_else(|p| p.into_inner());
        let f = &mut *guard;
        if f.settled {
            return;
        }
        self.settle(attempt, f);
        self.discard(attempt, f);
    }

    pub(super) fn artifact_fail(
        &self,
        f: &mut InFlight,
        attempt: AttemptId,
        code: ArtifactCode,
    ) -> ArtifactCode {
        if f.settled {
            return ArtifactCode::Stale;
        }
        self.settle(attempt, f);
        if code != ArtifactCode::Stale {
            self.record_artifact(f, attempt, artifacts::State::Failed, None);
        }
        self.discard(attempt, f);
        code
    }

    /// The offered entries whose bytes the tenant already holds, each leased to this publication: the worker sends no
    /// body for them, so nothing may reclaim them before the manifest that references them is written.
    pub(super) fn lease_held(
        &self,
        f: &InFlight,
        attempt: AttemptId,
    ) -> sentinel_store::Result<Vec<u32>> {
        let tenant = f.tenant;
        let found = self.store.read(|c| {
            let mut found = Vec::new();
            for (index, planned) in f.done.iter().enumerate() {
                if Objects::holds(c, tenant, planned.digest, planned.len)? {
                    found.push((index as u32, planned.digest, planned.len));
                }
            }
            Ok(found)
        })?;
        if found.is_empty() {
            return Ok(Vec::new());
        }
        let objects = Arc::clone(&self.objects);
        let holder = lease_holder(attempt, f.grant);
        self.write_store(move |tx| {
            let now = UnixMillis::now();
            let mut leased = Vec::with_capacity(found.len());
            for (index, digest, len) in found {
                if Objects::holds(tx, tenant, digest, len)? {
                    objects.lease(tx, tenant, digest, &holder, HELD_LEASE_MS, now)?;
                    leased.push(index);
                }
            }
            Ok(leased)
        })
    }

    /// Gives back what a settled publication holds in the store: its stages, and the leases on what the tenant
    /// already had.
    pub(super) fn discard(&self, attempt: AttemptId, f: &mut InFlight) {
        f.file = None;
        let done = std::mem::take(&mut f.done);
        if done.iter().all(|p| matches!(p.body, Captured::Pending)) {
            return;
        }
        let objects = Arc::clone(&self.objects);
        let (tenant, holder) = (f.tenant, lease_holder(attempt, f.grant));
        let _ = self.write(move |tx| {
            for planned in done {
                match planned.body {
                    Captured::Sent(staged) => {
                        objects.discard(tx, staged)?;
                    }
                    Captured::Held => {
                        objects.release_lease(tx, tenant, planned.digest, &holder)?;
                    }
                    Captured::Pending => {}
                }
            }
            Ok(())
        });
    }
}

/// How long a held object outlives a controller that died with the publication; a live one releases it sooner.
const HELD_LEASE_MS: i64 = 24 * 3_600_000;

pub(super) fn lease_holder(attempt: AttemptId, grant: u64) -> String {
    format!("artifact:{attempt}:{grant}")
}
