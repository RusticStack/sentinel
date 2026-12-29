//! What a worker gets to run its job: the spec, the checkouts, the secrets and the job token.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, Fence, RepoId, RunId, TenantId, UnixMillis, WorkerId};
use sentinel_github::apps::Apps;
use sentinel_protocol::negotiate::USUAL_TIME;
use sentinel_store::{Store, dispatch};

use super::Inner;
use crate::{
    Error, Result,
    session::{self, JobContext, Sender},
};

const SPEC_RESOLVERS: usize = 8;
const MAX_SPEC_QUEUE: usize = 4096;
const SPEC_ACK_WAIT: Duration = Duration::from_millis(dispatch::OFFER_ACK_MS as u64);
const SPEC_TRIES: u32 = 3;

pub(super) struct SpecRequest {
    pub(super) worker: WorkerId,
    pub(super) attempt: AttemptId,
    pub(super) sender: Sender,
}

pub(super) struct SpecDesk<T> {
    state: Mutex<DeskState<T>>,
}

struct DeskState<T> {
    running: usize,
    queue: VecDeque<((WorkerId, AttemptId), T)>,
    pending: HashSet<(WorkerId, AttemptId)>,
    per_worker: HashMap<WorkerId, usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Submitted {
    Start,
    Queued,
    Duplicate,
    Full,
}

impl<T> SpecDesk<T> {
    pub(super) fn new() -> Self {
        SpecDesk {
            state: Mutex::new(DeskState {
                running: 0,
                queue: VecDeque::new(),
                pending: HashSet::new(),
                per_worker: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DeskState<T>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn submit(&self, key: (WorkerId, AttemptId), request: T) -> Submitted {
        let mut state = self.lock();
        if state.pending.contains(&key) {
            return Submitted::Duplicate;
        }
        let queued = state.per_worker.get(&key.0).copied().unwrap_or(0);
        if state.queue.len() >= MAX_SPEC_QUEUE || queued >= dispatch::MAX_HELD_ATTEMPTS {
            return Submitted::Full;
        }
        state.pending.insert(key);
        *state.per_worker.entry(key.0).or_default() += 1;
        state.queue.push_back((key, request));
        if state.running < SPEC_RESOLVERS {
            state.running += 1;
            Submitted::Start
        } else {
            Submitted::Queued
        }
    }

    fn next(&self, done: Option<(WorkerId, AttemptId)>) -> Option<((WorkerId, AttemptId), T)> {
        let mut state = self.lock();
        if let Some(key) = done {
            state.pending.remove(&key);
        }
        match state.queue.pop_front() {
            Some((key, request)) => {
                if let Some(n) = state.per_worker.get_mut(&key.0) {
                    *n -= 1;
                    if *n == 0 {
                        state.per_worker.remove(&key.0);
                    }
                }
                Some((key, request))
            }
            None => {
                state.running -= 1;
                None
            }
        }
    }

    pub(super) fn not_started(&self) {
        self.lock().running -= 1;
    }
}

fn spec_backoff(try_no: u32, attempt: AttemptId) -> Duration {
    let base = 100u64 << try_no.min(4);
    let quarter = base / 4;
    let noise = u64::from(attempt.as_bytes()[15] ^ attempt.as_bytes()[7]);
    Duration::from_millis(base - quarter + noise % (2 * quarter + 1))
}

impl Inner {
    pub(super) fn resolve_specs(&self) {
        let mut done = None;
        while let Some((key, request)) = self.specs.next(done.take()) {
            self.serve_spec(&request);
            done = Some(key);
        }
    }

    fn no_spec(request: &SpecRequest) {
        let _ = request.sender.send(&session::ServerMessage::NoSpec {
            attempt: *request.attempt.as_bytes(),
        });
    }

    fn spec_gate(&self, request: &SpecRequest) -> Option<dispatch::SpecGate> {
        let (worker, attempt) = (request.worker, request.attempt);
        let started = Instant::now();
        let mut pause = Duration::from_millis(2);
        let mut faults = 0;
        loop {
            match self.store.read(|c| dispatch::spec_gate(c, worker, attempt)) {
                Ok(dispatch::SpecGate::Unacknowledged) => {
                    if started.elapsed() >= SPEC_ACK_WAIT {
                        return None;
                    }
                    thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(100));
                }
                Ok(gate) => return Some(gate),
                Err(_) => {
                    faults += 1;
                    if faults >= SPEC_TRIES {
                        return None;
                    }
                    thread::sleep(spec_backoff(faults, attempt));
                }
            }
        }
    }

    fn settle_canceled(&self, request: &SpecRequest, fence: Fence) {
        let (worker, attempt) = (request.worker, request.attempt);
        if self
            .write(move |tx| dispatch::decline(tx, worker, attempt, fence, UnixMillis::steady()))
            .is_ok()
        {
            self.stats.handed_back.fetch_add(1, Ordering::Relaxed);
            self.wake();
            Self::no_spec(request);
        }
    }

    fn refuse_secrets(&self, request: &SpecRequest, seen: Option<String>) {
        let (worker, attempt) = (request.worker, request.attempt);
        let settled = self.write(move |tx| {
            let now = UnixMillis::steady();
            let Some(refusal) =
                sentinel_store::secrets::refuse_delivery(tx, worker, attempt, seen)?
            else {
                return Ok(None);
            };
            let summary = sentinel_protocol::summary::AttemptSummary {
                detail: refusal.detail,
                ..Default::default()
            };
            let bytes = summary
                .encode()
                .map_err(|_| sentinel_store::Error::InvalidInput("attempt summary"))?;
            dispatch::refuse(
                tx,
                worker,
                attempt,
                refusal.fence,
                refusal.class,
                &bytes,
                now,
            )
            .map(Some)
        });
        if let Ok(Some(state)) = settled {
            self.stats.reports.fetch_add(1, Ordering::Relaxed);
            if state.is_terminal() {
                self.released(worker, attempt);
                self.wake();
            }
        }
    }

    fn serve_spec(&self, request: &SpecRequest) {
        let (worker, attempt) = (request.worker, request.attempt);
        match self.spec_gate(request) {
            None => return,
            Some(dispatch::SpecGate::NotHeld) => return Self::no_spec(request),
            Some(dispatch::SpecGate::Canceled(fence)) => {
                return self.settle_canceled(request, fence);
            }
            Some(dispatch::SpecGate::Ready | dispatch::SpecGate::Unacknowledged) => {}
        }
        let key = self
            .source_key
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let apps = self.source_apps();
        let settings = self.store.settings();
        for try_no in 0..SPEC_TRIES {
            match resolve_spec(
                &self.store,
                key.clone(),
                &apps,
                &settings.source_destinations,
                worker,
                attempt,
            ) {
                Ok(mut spec) => {
                    let told = self
                        .peer(worker)
                        .is_some_and(|peer| peer.protocol >= USUAL_TIME);
                    if !told {
                        spec.0.usual = None;
                    }
                    // What cannot be put on the wire never will be: the worker is told so at once, or it would ask
                    // again until it hands the attempt back, and the job would be placed over and over.
                    if let Err(Error::Protocol(what)) =
                        send_resolved(&request.sender, attempt, spec)
                    {
                        tracing::warn!(
                            event = "spec_not_sent",
                            attempt = %attempt,
                            reason = what,
                            "the job's specification does not fit the worker link"
                        );
                        Self::no_spec(request);
                    }
                    return;
                }
                Err(fault @ (SpecFault::Refused | SpecFault::Denied(_))) => {
                    let seen = match fault {
                        SpecFault::Denied(seen) => Some(seen),
                        _ => None,
                    };
                    match self.spec_gate(request) {
                        Some(dispatch::SpecGate::Canceled(fence)) => {
                            self.settle_canceled(request, fence);
                        }
                        None => {}
                        Some(_) => {
                            self.refuse_secrets(request, seen);
                            Self::no_spec(request);
                        }
                    }
                    return;
                }
                Err(SpecFault::Transient) => {
                    if try_no + 1 < SPEC_TRIES {
                        thread::sleep(spec_backoff(try_no, attempt));
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SpecFault {
    Refused,
    /// Refused, for a reason that the job's author can be told.
    Denied(String),
    Transient,
}

/// A job whose checkouts the controller is about to deliver: the run and tenant they belong to, the run's
/// own checkout as the manifest's first row, and every additional checkout with its grant already checked.
struct PendingJob {
    tenant: TenantId,
    run: RunId,
    primary: sentinel_store::sources::ResolvedSource,
    /// A manifest row for the run's own checkout is already recorded.
    recorded_primary: bool,
    pending: Vec<PendingCheckout>,
}

struct PendingCheckout {
    /// Its position among the job's checkouts; 0 is the run's own.
    index: u32,
    repo: RepoId,
    name: String,
    path: String,
    /// Absent for a private submodule: only its access is delivered.
    ref_name: Option<String>,
    history: String,
    /// The revision the run's manifest already records for it, which a rerun must resolve.
    recorded: Option<sentinel_store::sources::ResolvedSource>,
    binding: sentinel_intake::source::Binding,
}

/// One Git round trip that turns a checkout's ref into the commit the run records. Its own scratch directory
/// holds the access's helper files and is removed on every path.
fn resolve_checkout(
    checkout: &PendingCheckout,
    ref_name: &str,
    access: &sentinel_protocol::source::Access,
    attempt: AttemptId,
) -> std::result::Result<String, SpecFault> {
    let dir = std::env::temp_dir().join(format!("sentinel-resolve-{}-{}", attempt, checkout.index));
    let _ = std::fs::remove_dir_all(&dir);
    let created = {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)
    };
    if created.is_err() {
        return Err(SpecFault::Transient);
    }
    let asked = sentinel_git::ls_remote_ref(
        &dir,
        &checkout.binding.metadata.binding.remote,
        Some(access),
        ref_name,
        CHECKOUT_RESOLVE_TIMEOUT,
    );
    let _ = std::fs::remove_dir_all(&dir);
    match asked {
        // An annotated tag is peeled: the commit is what a run builds, not the tag object.
        Ok(sentinel_git::Asked { tip: Some(tip), .. }) => Ok(tip.peeled.unwrap_or(tip.oid)),
        // The ref the pipeline names no longer exists at its remote: nothing to substitute, so refuse.
        Ok(_) => Err(SpecFault::Refused),
        Err(error) => Err(checkout_fault(&error)),
    }
}

/// A remote that cannot be reached is asked again; one that answered "no" would answer the same.
fn checkout_fault(error: &sentinel_git::Error) -> SpecFault {
    use sentinel_git::{Cause, Error as Git};
    match error {
        Git::UnsupportedPlatform | Git::Preparation(_) => SpecFault::Refused,
        Git::Remote { cause, .. } if *cause != Cause::Network => SpecFault::Refused,
        _ => SpecFault::Transient,
    }
}

/// One checkout's ref resolved by one bounded `git ls-remote`, with no mirror and no history: nothing but
/// the tip is asked for.
const CHECKOUT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

impl From<sentinel_store::Error> for SpecFault {
    fn from(error: sentinel_store::Error) -> Self {
        use sentinel_store::Error as E;
        match error {
            E::NotFound
            | E::Forbidden
            | E::Conflict
            | E::Corrupt(_)
            | E::InvalidInput(_)
            | E::Transition(_)
            | E::Spec(_)
            | E::Unresolved => SpecFault::Refused,
            _ => SpecFault::Transient,
        }
    }
}

pub(super) fn approved(
    destinations: &[String],
    binding: &sentinel_intake::source::Binding,
) -> bool {
    sentinel_store::sources::destination_approved(
        destinations,
        &binding.metadata.binding.remote,
        binding.forge.is_some(),
    )
}

fn resolve_spec(
    store: &Store,
    key: Option<Arc<sentinel_auth::sealed::Key>>,
    apps: &Apps,
    destinations: &[String],
    worker: WorkerId,
    attempt: AttemptId,
) -> std::result::Result<
    (
        JobContext,
        Vec<u8>,
        Option<sentinel_store::secrets::PreparedDelivery>,
    ),
    SpecFault,
> {
    use sentinel_store::{Error as StoreError, secrets, sources};
    let (mut context, bytes, binding, requires_secret_delivery, job) = store.read(|conn| {
        let tx = conn.unchecked_transaction()?;
        let c = dispatch::job_context(&tx, worker, attempt)?;
        let mut bytes = dispatch::spec_bytes(&tx, worker, attempt)?;
        let context = JobContext {
            source: None,
            source_valid_until: None,
            checkouts: Vec::new(),
            run: c.run,
            repo: c.repo,
            repo_name: c.repo_name,
            job: c.job,
            job_name: c.job_name,
            sha: c.sha,
            event: c.event,
            cancelled: c.cancelled,
            needs: c.needs,
            tenant: c.tenant,
            trust: c.trust,
            outputs: c.outputs,
            reuse_fresh: c.reuse_fresh,
            storage: sentinel_auth::storage::StorageKey::derive(
                key.as_deref(),
                worker.as_bytes(),
                c.tenant.as_bytes(),
            ),
            usual: c
                .usual_ms
                .and_then(|ms| u64::try_from(ms).ok())
                .map(Duration::from_millis),
        };
        let mut spec = sentinel_pipeline::RunSpec::decode(&bytes)
            .map_err(|_| StoreError::Corrupt("run spec"))?;
        let job_index = spec
            .pipeline
            .jobs
            .iter()
            .position(|job| job.name == context.job_name)
            .ok_or(StoreError::Corrupt("job spec index"))?;
        let requires_secret_delivery = spec.pipeline.jobs[job_index]
            .spec
            .requires_secret_delivery();
        let binding = match sentinel_intake::source::lookup_conn(&tx, context.repo)? {
            None => None,
            Some(binding) => {
                if !approved(destinations, &binding) {
                    return Err(StoreError::Forbidden);
                }
                let now = UnixMillis::steady();
                let (tenant, repo) = sources::attempt_repo(&tx, worker, attempt, now)?;
                if (tenant, repo) != (binding.tenant, binding.repo) {
                    return Err(StoreError::Forbidden);
                }
                sources::validate_source(&tx, repo, &spec.source)?;
                // A run recorded before the repository was renamed is fetched from where it is now.
                if spec.source.repo != binding.metadata.binding.remote {
                    spec.source
                        .repo
                        .clone_from(&binding.metadata.binding.remote);
                    bytes = spec.encode().map_err(StoreError::Spec)?;
                }
                Some(binding)
            }
        };
        // The run's own checkout is recorded as the manifest's first row, and each declared checkout is
        // looked up in the same transaction as the primary's grant: a repository this tenant does not hold,
        // one with no binding, or one the deployment's destination allowlist refuses is a refusal here.
        let (tenant, run) = (c.tenant, c.run);
        let job_spec = &spec.pipeline.jobs[job_index];
        let history = job_spec.spec.history.label();
        let primary = sources::ResolvedSource {
            job_index: job_index as u32,
            checkout_index: 0,
            repo: context.repo,
            name: context.repo_name.clone(),
            path: String::new(),
            ref_name: spec.source.ref_name.clone(),
            revision: spec.source.sha.clone(),
            history: history.clone(),
            resolved: UnixMillis::steady(),
        };
        let manifest = sources::job_manifest(&tx, tenant, run, job_index as u32)?;
        let mut pending = Vec::with_capacity(job_spec.spec.checkouts.len());
        for (position, declared) in job_spec.spec.checkouts.iter().enumerate() {
            let index = position as u32 + 1;
            let repo = sentinel_store::lookup::repo_by_name(&tx, tenant, &declared.repo)?;
            let binding =
                sentinel_intake::source::lookup_conn(&tx, repo)?.ok_or(StoreError::Forbidden)?;
            if !approved(destinations, &binding)
                || !binding.metadata.binding.allows(&declared.ref_name)
            {
                return Err(StoreError::Forbidden);
            }
            let recorded = manifest.iter().find(|row| row.checkout_index == index);
            if let Some(row) = recorded
                && (row.repo != repo || row.path != declared.path)
            {
                return Err(StoreError::Corrupt("run_sources"));
            }
            pending.push(PendingCheckout {
                index,
                repo,
                name: declared.repo.clone(),
                path: declared.path.clone(),
                ref_name: Some(declared.ref_name.clone()),
                history: declared.history.label(),
                recorded: recorded.cloned(),
                binding,
            });
        }
        for name in job_spec.spec.submodules.iter().flat_map(|s| &s.private) {
            let repo = sentinel_store::lookup::repo_by_name(&tx, tenant, name)?;
            let binding =
                sentinel_intake::source::lookup_conn(&tx, repo)?.ok_or(StoreError::Forbidden)?;
            if !approved(destinations, &binding) {
                return Err(StoreError::Forbidden);
            }
            pending.push(PendingCheckout {
                index: pending.len() as u32 + 1,
                repo,
                name: name.clone(),
                path: String::new(),
                ref_name: None,
                history: String::new(),
                recorded: None,
                binding,
            });
        }
        Ok((
            context,
            bytes,
            binding,
            requires_secret_delivery,
            PendingJob {
                tenant,
                run,
                primary,
                recorded_primary: !manifest.is_empty() && manifest[0].checkout_index == 0,
                pending,
            },
        ))
    })?;
    if let Some(binding) = binding {
        let access = sentinel_intake::source::issue(
            store,
            key.as_deref(),
            apps,
            &binding,
            UnixMillis::now(),
        )
        .map_err(|e| match e {
            sentinel_intake::source::Error::Unavailable(_) => SpecFault::Transient,
            sentinel_intake::source::Error::Refused(_) => SpecFault::Refused,
        })?;
        let (tenant, repo) = (binding.tenant, binding.repo);
        store.read(move |conn| {
            if sources::attempt_repo(conn, worker, attempt, UnixMillis::steady())? != (tenant, repo)
            {
                return Err(StoreError::Forbidden);
            }
            Ok(())
        })?;
        context.source = Some(access);
    }
    if !job.pending.is_empty() {
        let mut resolved = Vec::with_capacity(job.pending.len());
        let mut fresh = Vec::with_capacity(job.pending.len());
        for checkout in &job.pending {
            let access = sentinel_intake::source::issue(
                store,
                key.as_deref(),
                apps,
                &checkout.binding,
                UnixMillis::now(),
            )
            .map_err(|e| match e {
                sentinel_intake::source::Error::Unavailable(_) => SpecFault::Transient,
                sentinel_intake::source::Error::Refused(_) => SpecFault::Refused,
            })?;
            // One access serves both: the one Git round trip that resolves the ref, and the fetch the
            // worker makes with it.
            let revision = match (&checkout.recorded, &checkout.ref_name) {
                (Some(row), _) => Some(row.revision.clone()),
                (None, Some(name)) => Some(resolve_checkout(checkout, name, &access, attempt)?),
                (None, None) => None,
            };
            if checkout.recorded.is_none()
                && let Some(revision) = &revision
            {
                fresh.push(sources::ResolvedSource {
                    job_index: job.primary.job_index,
                    checkout_index: checkout.index,
                    repo: checkout.repo,
                    name: checkout.name.clone(),
                    path: checkout.path.clone(),
                    ref_name: checkout.ref_name.clone(),
                    revision: revision.clone(),
                    history: checkout.history.clone(),
                    resolved: UnixMillis::now(),
                });
            }
            resolved.push(session::CheckoutSource::at_arrival(
                checkout.index,
                checkout.repo,
                revision,
                checkout.recorded.is_some(),
                access,
            ));
        }
        let (tenant, run, primary, recorded_primary) = (
            job.tenant,
            job.run,
            job.primary.clone(),
            job.recorded_primary,
        );
        // The fence is rechecked in the same transaction that writes the manifest, so an attempt that lost
        // its lease records nothing.
        store.writer().write(move |tx| {
            if sources::attempt_repo(tx, worker, attempt, UnixMillis::steady())?.0 != tenant {
                return Err(StoreError::Forbidden);
            }
            if !recorded_primary {
                sources::record_resolution(tx, tenant, run, &primary)?;
            }
            for row in &fresh {
                sources::record_resolution(tx, tenant, run, row)?;
            }
            Ok(())
        })?;
        context.checkouts = resolved;
    }
    let prepared = if requires_secret_delivery {
        let Some(key) = key else {
            return Err(SpecFault::Refused);
        };
        let token = job_token(store, apps, worker, attempt)?;
        let (issued, ends) = token.map_or((None, None), |(issued, app)| {
            let secret = issued.secret.as_slice().to_vec();
            (Some(issued), Some((app, secret)))
        });
        match secrets::deliver(store, key, worker, attempt, issued, UnixMillis::now()) {
            Ok(prepared) => Some(prepared),
            Err(error) => {
                // Nothing recorded it for sure, so nothing else would end it.
                if let Some((app, secret)) = ends {
                    let secret = sentinel_protocol::secrets::SecretBytes::new(secret);
                    if let Ok(secret) = str::from_utf8(secret.as_slice()) {
                        let _ = app.revoke(secret);
                    }
                }
                return Err(error.into());
            }
        }
    } else {
        None
    };
    Ok((context, bytes, prepared))
}

/// The GitHub token a job declares, for its own repository and with exactly its permissions.
fn job_token(
    store: &Store,
    apps: &Apps,
    worker: WorkerId,
    attempt: AttemptId,
) -> std::result::Result<
    Option<(
        sentinel_store::job_tokens::Issued,
        Arc<sentinel_github::app::App>,
    )>,
    SpecFault,
> {
    let wanted = store.read(|conn| {
        sentinel_store::job_tokens::wanted(conn, worker, attempt, UnixMillis::steady())
    })?;
    let Some(wanted) = wanted else {
        return Ok(None);
    };
    let grant = &wanted.grant;
    let app = apps.app(grant.app).ok_or_else(|| {
        SpecFault::Denied("permissions: the repository's GitHub App is not in force".into())
    })?;
    let permissions: Vec<(&str, &str)> = wanted
        .permissions
        .iter()
        .map(|p| (p.scope.api(), p.access.as_str()))
        .collect();
    let mut token = app
        .job_token(
            grant.installation,
            grant.account,
            grant.repo,
            &wanted.remote,
            UnixMillis::now().0,
            &permissions,
        )
        .map_err(|error| match error {
            sentinel_github::Error::Refused(why) => {
                SpecFault::Denied(format!("permissions: no GitHub token: {why}"))
            }
            _ => SpecFault::Transient,
        })?;
    Ok(Some((
        sentinel_store::job_tokens::Issued {
            app: grant.app,
            expires_ms: token.expires_ms,
            secret: sentinel_protocol::secrets::SecretBytes::new(
                std::mem::take(&mut token.secret).into_bytes(),
            ),
        },
        app,
    )))
}

fn send_resolved(
    sender: &Sender,
    attempt: AttemptId,
    (mut context, bytes, delivery): (
        JobContext,
        Vec<u8>,
        Option<sentinel_store::secrets::PreparedDelivery>,
    ),
) -> Result<()> {
    use session::ServerMessage;
    if bytes.len() > session::MAX_SPEC_BYTES {
        return Err(Error::Protocol("spec size"));
    }
    session::send_context(sender, &mut context, attempt)?;
    if let Some(access) = context.source {
        sender.send(&ServerMessage::Source {
            attempt: *attempt.as_bytes(),
            access,
        })?;
    }
    for checkout in &context.checkouts {
        sender.send(&ServerMessage::CheckoutSource {
            attempt: *attempt.as_bytes(),
            index: checkout.index,
            repo: *checkout.repo.as_bytes(),
            revision: checkout.revision.clone(),
            recorded: checkout.recorded,
            access: checkout.access.clone(),
        })?;
    }
    if let Some(prepared) = delivery {
        use sentinel_protocol::secrets::{MAX_DELIVERY_BYTES, SecretBytes};
        let fence = prepared.fence;
        let payload = prepared.encoded;
        if payload.is_empty() || payload.len() > MAX_DELIVERY_BYTES {
            return sender.send(&ServerMessage::NoSpec {
                attempt: *attempt.as_bytes(),
            });
        }
        let length =
            u32::try_from(payload.len()).map_err(|_| Error::Protocol("secret bundle length"))?;
        sender.send(&ServerMessage::SecretBegin {
            attempt: *attempt.as_bytes(),
            fence: fence.0,
            length,
        })?;
        let chunks = payload.as_slice().chunks(session::SPEC_CHUNK_BYTES);
        let count = chunks.len();
        for (seq, chunk) in chunks.enumerate() {
            sender.send_sensitive(&ServerMessage::SecretChunk {
                attempt: *attempt.as_bytes(),
                fence: fence.0,
                seq: seq as u32,
                last: seq + 1 == count,
                bytes: SecretBytes::copy_from(chunk),
            })?;
        }
    }
    let chunks = bytes.chunks(session::SPEC_CHUNK_BYTES);
    let count = chunks.len();
    if count == 0 {
        return sender.send(&ServerMessage::Spec {
            attempt: *attempt.as_bytes(),
            seq: 0,
            last: true,
            bytes: Vec::new(),
        });
    }
    for (seq, chunk) in chunks.enumerate() {
        sender.send(&ServerMessage::Spec {
            attempt: *attempt.as_bytes(),
            seq: seq as u32,
            last: seq + 1 == count,
            bytes: chunk.to_vec(),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn only_an_unreachable_remote_is_asked_again_for_a_checkout() {
        use sentinel_git::{Cause, Error as Git};
        let remote = |cause| Git::Remote {
            cause,
            what: String::new(),
        };
        for again in [
            remote(Cause::Network),
            Git::Timeout("git ls-remote"),
            Git::Io(std::io::Error::other("disk")),
        ] {
            assert_eq!(checkout_fault(&again), SpecFault::Transient, "{again:?}");
        }
        for final_ in [
            remote(Cause::Auth),
            remote(Cause::RefMissing),
            remote(Cause::Other),
            Git::Preparation(String::new()),
        ] {
            assert_eq!(checkout_fault(&final_), SpecFault::Refused, "{final_:?}");
        }
    }

    #[test]
    fn the_spec_desk_serves_a_burst_past_its_resolver_bound_in_order() {
        let desk = std::sync::Arc::new(SpecDesk::<usize>::new());
        let worker = WorkerId::new();
        let keys: Vec<(WorkerId, AttemptId)> =
            (0..20).map(|_| (worker, AttemptId::new())).collect();
        let mut starts = 0;
        for (i, key) in keys.iter().enumerate() {
            match desk.submit(*key, i) {
                Submitted::Start => starts += 1,
                Submitted::Queued => {}
                other => panic!("request {i} was {other:?}"),
            }
        }
        assert_eq!(starts, SPEC_RESOLVERS);
        assert_eq!(desk.submit(keys[3], 99), Submitted::Duplicate);
        let running = std::sync::Arc::new(AtomicUsize::new(0));
        let peak = std::sync::Arc::new(AtomicUsize::new(0));
        let served = std::sync::Arc::new(Mutex::new(Vec::new()));
        let threads: Vec<_> = (0..starts)
            .map(|_| {
                let (desk, running, peak, served) = (
                    std::sync::Arc::clone(&desk),
                    std::sync::Arc::clone(&running),
                    std::sync::Arc::clone(&peak),
                    std::sync::Arc::clone(&served),
                );
                thread::spawn(move || {
                    let mut done = None;
                    while let Some((key, i)) = desk.next(done.take()) {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(5));
                        served.lock().unwrap().push(i);
                        running.fetch_sub(1, Ordering::SeqCst);
                        done = Some(key);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let mut served = served.lock().unwrap().clone();
        served.sort_unstable();
        assert_eq!(served, (0..20).collect::<Vec<_>>());
        assert!(peak.load(Ordering::SeqCst) <= SPEC_RESOLVERS);
        assert_eq!(desk.submit(keys[3], 3), Submitted::Start);
        let desk = SpecDesk::<()>::new();
        for _ in 0..dispatch::MAX_HELD_ATTEMPTS {
            assert_ne!(desk.submit((worker, AttemptId::new()), ()), Submitted::Full);
        }
        assert_eq!(desk.submit((worker, AttemptId::new()), ()), Submitted::Full);
        assert_ne!(
            desk.submit((WorkerId::new(), AttemptId::new()), ()),
            Submitted::Full
        );
    }
}
