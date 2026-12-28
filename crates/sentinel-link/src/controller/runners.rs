//! Runner mode: one thread that owns every GitHub call it needs, so neither dispatch nor a worker's session ever
//! waits for GitHub. Each round it ends the leases that are over, registers a runner for each accepted lease and
//! places new ones; less often it retires idle runners, removes registrations and compares jobs with GitHub.
//! The store holds the state; this thread keeps only tokens, back-offs and cursors.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, Weak, atomic::Ordering},
    thread,
    time::Duration,
};

use sentinel_core::{
    InstallationId, Labelled, RepoId, RunnerClass, RunnerLeaseId, TenantId, UnixMillis, WorkerId,
};
use sentinel_github::{
    app::{App, Token},
    runner::{Job, Scope, Standing, Status, Unregistered},
};
use sentinel_protocol::secrets::SecretBytes;
use sentinel_store::{
    runner::{self as jobs, JobState, Observed},
    runner_lease::{self as leases, Binding, Placed, Registering},
};

use super::{Controller, Inner, Peer, WARN_INTERVAL_MS};
use crate::{
    runner::{Pace, github_owner_repo, scope},
    session::{self, DISPATCH_WRITE_BOUND, RunnerLeaseWire, ServerMessage},
};

const ROUND: Duration = Duration::from_secs(1);
/// While the deployment serves no class: what is left of leases still ends, and nothing else can happen.
const UNSERVED_ROUND: Duration = Duration::from_secs(15);
/// How often idle runners are retired and registrations removed.
const CHORES_MS: i64 = 15_000;
/// Leases read in one step, so what cannot be served now does not hide the rest, and those GitHub is asked about.
const READ: u32 = 256;
const REGISTER_BATCH: usize = 8;
const CHORE_BATCH: usize = 16;
/// Leases placed on one worker in one round.
const PLACES_PER_WORKER: usize = 4;
/// Repositories compared by rotation in one pass, and as many again with jobs that have waited `OVERDUE_MS`.
const RECONCILE_REPOS: u32 = 8;
const OVERDUE_MS: i64 = 300_000;
/// Workflow runs listed per state and repository, and jobs asked about one by one.
const RECONCILE_RUNS: usize = 10;
const RECONCILE_JOBS: u32 = 64;
/// A repository whose GitHub calls fail is left alone this long, doubling up to the most.
const BACKOFF_MS: i64 = 5_000;
const MAX_BACKOFF_MS: i64 = 300_000;
/// How long a worker that declined an offer, or whose runner ended before it had a job, gets no other.
const REST_MS: i64 = 30_000;
/// How long an accepted lease waits for its worker's link before the job is served elsewhere.
const ABSENT_MS: i64 = 60_000;
/// Left of a token's life when it is replaced.
const TOKEN_MARGIN_MS: i64 = 300_000;

const GROUP_PUBLIC: &str = "runner_group_public";
const WORKER_ABSENT: &str = "worker_absent";

/// What the sessions share with the runner thread.
pub(super) struct Desk {
    thread: thread::Thread,
    /// Workers that declined an offer or lost a runner before its job, and until when they get none.
    resting: Mutex<HashMap<WorkerId, i64>>,
}

impl Controller {
    /// Serves runner mode for the classes the deployment's settings name. The first call stands.
    pub fn serve_runners(&self, pace: Pace) {
        let watched = Arc::downgrade(&self.inner);
        let spawned = sentinel_core::vital::spawn("sentinel-runner", move || run(&watched, pace));
        match spawned {
            Ok(handle) => {
                let _ = self.inner.runners.set(Desk {
                    thread: handle.thread().clone(),
                    resting: Mutex::default(),
                });
            }
            Err(e) => tracing::error!(event = "runner_mode_unavailable", error = %e),
        }
    }
}

fn run(watched: &Weak<Inner>, pace: Pace) {
    let mut desk = Runners {
        pace,
        classes: Vec::new(),
        group: 0,
        tokens: HashMap::new(),
        failing: HashMap::new(),
        told: HashSet::new(),
        after: None,
        chores_at: i64::MIN,
        reconcile_at: i64::MIN,
        warned_at: i64::MIN,
    };
    loop {
        thread::park_timeout(if desk.classes.is_empty() {
            UNSERVED_ROUND
        } else {
            ROUND
        });
        let Some(inner) = watched.upgrade() else {
            return;
        };
        if inner.stop.load(Ordering::Acquire) {
            return;
        }
        desk.round(&inner);
    }
}

impl Inner {
    pub(super) fn wake_runners(&self) {
        if let Some(desk) = self.runners.get() {
            desk.thread.unpark();
        }
    }

    pub(super) fn runner_acked(&self, worker: WorkerId, lease: RunnerLeaseId, accepted: bool) {
        let now = UnixMillis::steady();
        let written = self.write_store(move |tx| {
            if accepted {
                // An offer that lapsed meanwhile stays released: the worker's next list of leases names it,
                // and it is stopped.
                leases::accept(tx, worker, lease, now)
            } else {
                leases::release(tx, worker, lease, leases::DECLINED, now)
            }
        });
        if let Err(e) = written {
            self.failed(false, "runner_ack", &e);
        }
        if !accepted {
            self.rest(worker, now);
        }
        self.wake_runners();
    }

    fn rest(&self, worker: WorkerId, now: UnixMillis) {
        if let Some(desk) = self.runners.get() {
            desk.resting
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(worker, now.0 + REST_MS);
        }
    }

    pub(super) fn runner_ended(&self, worker: WorkerId, lease: RunnerLeaseId) {
        let now = UnixMillis::steady();
        let ended = self.write_store(move |tx| {
            let waited = leases::waits(tx, lease)?;
            let released = leases::release(tx, worker, lease, leases::SANDBOX_GONE, now)?;
            Ok((released, waited))
        });
        match ended {
            Ok((true, waited)) => {
                // Nobody stopped it and it had no job: a machine that cannot run it would fail the next one too.
                if waited {
                    self.rest(worker, now);
                }
                self.stats.runner_ended.fetch_add(1, Ordering::Relaxed);
                self.wake();
                self.wake_runners();
            }
            Ok((false, _)) => {}
            Err(e) => self.failed(false, "runner_ended", &e),
        }
    }

    /// Bring the store and a worker's own list of leases together. Writes only when they differ.
    pub(super) fn runner_held(&self, worker: WorkerId, held: &[RunnerLeaseId]) {
        let compared = match self.store.read(|c| leases::compare(c, worker, held)) {
            Ok(compared) => compared,
            Err(e) => return self.failed(false, "runner_held", &e),
        };
        if !compared.stop.is_empty()
            && let Some(peer) = self.peer(worker)
        {
            let _ = stop(&peer, &compared.stop);
        }
        if compared.gone.is_empty() && compared.taken.is_empty() {
            return;
        }
        let now = UnixMillis::steady();
        let gone = compared.gone.len() as u64;
        let written = self.write_store(move |tx| {
            for lease in compared.taken {
                leases::accept(tx, worker, lease, now)?;
            }
            for lease in compared.gone {
                leases::release(tx, worker, lease, leases::SANDBOX_GONE, now)?;
            }
            Ok(())
        });
        match written {
            Ok(()) => {
                self.stats.runner_ended.fetch_add(gone, Ordering::Relaxed);
                self.wake();
                self.wake_runners();
            }
            Err(e) => self.failed(false, "runner_held", &e),
        }
    }
}

fn stop(peer: &Peer, leases: &[RunnerLeaseId]) -> crate::Result<()> {
    session::push(
        &peer.sender,
        &ServerMessage::RunnerStop {
            leases: leases.iter().map(|lease| *lease.as_bytes()).collect(),
        },
    )
}

fn offer(peer: &Peer, placed: &Placed) -> crate::Result<()> {
    peer.sender.send_bounded(
        &ServerMessage::RunnerOffer(RunnerLeaseWire {
            lease: *placed.id.as_bytes(),
            class: placed.class.to_string(),
            lifetime_secs: (leases::LIFETIME_MS / 1_000) as u64,
            cpu_millis: placed.cpu_millis as u64,
            memory_bytes: placed.memory_bytes as u64,
        }),
        DISPATCH_WRITE_BOUND,
    )
}

/// One repository as GitHub is asked about it: its binding, and a token for it.
struct Access {
    app: Arc<App>,
    binding: Binding,
    token: Arc<Token>,
}

/// Why there is none.
#[derive(PartialEq, Eq)]
enum Denied {
    /// The App's key does not open, the repository is backing off, or GitHub gave no token.
    Wait,
    /// Nothing can act for the repository any more.
    Unbound,
}

impl Access {
    /// Where its runners live. `None` for a remote that is no GitHub repository.
    fn scope(&self) -> Option<Scope<'_>> {
        let b = &self.binding;
        scope(&b.remote, &b.login, b.personal)
    }

    fn private(&self) -> sentinel_github::Result<bool> {
        let b = &self.binding;
        self.app
            .repository_private(&self.token, b.repository, b.account, &b.remote)
    }
}

struct Runners {
    pace: Pace,
    /// The classes and the runner group in force since this round began.
    classes: Vec<RunnerClass>,
    group: u64,
    /// A token is of one installation: a repository that moved to another needs a new one.
    tokens: HashMap<RepoId, (InstallationId, Arc<Token>)>,
    /// Repositories whose GitHub calls fail: until when they are left alone, and the pause that was.
    failing: HashMap<RepoId, (i64, i64)>,
    /// Leases that are over and whose worker has been told so. A worker's own list repeats a lost stop.
    told: HashSet<RunnerLeaseId>,
    after: Option<(TenantId, RepoId)>,
    chores_at: i64,
    reconcile_at: i64,
    warned_at: i64,
}

impl Runners {
    fn round(&mut self, inner: &Inner) {
        let now = UnixMillis::steady();
        let runners = &inner.store.settings().runners;
        (self.classes, self.group) = (runners.parsed(), runners.group_id);
        match inner.store.read(|c| leases::sweep_due(c, now)) {
            Ok(true) => {
                if let Err(e) = inner.write_store(move |tx| leases::sweep(tx, now)) {
                    inner.failed(false, "runner_sweep", &e);
                }
            }
            Ok(false) => {}
            Err(e) => inner.failed(false, "runner_sweep", &e),
        }
        self.failing
            .retain(|_, (until, step)| until.saturating_add(*step) > now.0);
        self.register(inner, now);
        self.place(inner, now);
        if now.0.saturating_sub(self.chores_at) >= CHORES_MS.min(self.pace.idle_ms) {
            self.chores_at = now.0;
            self.retire_idle(inner, now);
            self.unregister(inner, now);
        }
        if now.0.saturating_sub(self.reconcile_at) >= self.pace.reconcile_ms {
            self.reconcile_at = now.0;
            self.reconcile(inner, now);
        }
        self.stop_ending(inner);
    }

    fn stop_ending(&mut self, inner: &Inner) {
        let ending = match inner.store.read(leases::ending) {
            Ok(ending) => ending,
            Err(e) => return inner.failed(false, "runner_stop", &e),
        };
        self.told
            .retain(|told| ending.iter().any(|(_, lease)| lease == told));
        let mut fresh: HashMap<WorkerId, Vec<RunnerLeaseId>> = HashMap::new();
        for (worker, lease) in ending {
            if self.told.insert(lease) {
                fresh.entry(worker).or_default().push(lease);
            }
        }
        for (worker, leases) in fresh {
            if let Some(peer) = inner.peer(worker).filter(|peer| peer.ranked()) {
                let _ = stop(&peer, &leases);
            }
        }
    }

    /// Everything a GitHub call about the repository needs.
    fn access(
        &mut self,
        inner: &Inner,
        tenant: TenantId,
        repo: RepoId,
        now: UnixMillis,
    ) -> Result<Access, Denied> {
        if self
            .failing
            .get(&repo)
            .is_some_and(|(until, _)| *until > now.0)
        {
            return Err(Denied::Wait);
        }
        let binding = match inner.store.read(move |c| leases::binding(c, tenant, repo)) {
            Ok(Some(binding)) => binding,
            Ok(None) => {
                self.withdraw(inner, tenant, repo, leases::UNBOUND);
                return Err(Denied::Unbound);
            }
            Err(e) => {
                inner.failed(false, "runner_binding", &e);
                return Err(Denied::Wait);
            }
        };
        // This repository alone waits: those of another App go on.
        let Some(app) = inner.source_apps().app(binding.app) else {
            self.unavailable(repo, None, now);
            return Err(Denied::Wait);
        };
        let wall = UnixMillis::now().0;
        self.tokens
            .retain(|_, (_, token)| token.expires_ms > wall + TOKEN_MARGIN_MS);
        if let Some((installation, token)) = self.tokens.get(&repo)
            && *installation == binding.id
        {
            let token = Arc::clone(token);
            return Ok(Access {
                app,
                binding,
                token,
            });
        }
        let Some(scope) = scope(&binding.remote, &binding.login, binding.personal) else {
            self.withdraw(inner, tenant, repo, leases::UNBOUND);
            return Err(Denied::Unbound);
        };
        match app.runner_token(
            binding.installation,
            binding.account,
            binding.repository,
            &scope,
            wall,
        ) {
            Ok(token) => {
                let token = Arc::new(token);
                self.tokens.insert(repo, (binding.id, Arc::clone(&token)));
                Ok(Access {
                    app,
                    binding,
                    token,
                })
            }
            Err(e) => {
                self.unavailable(repo, Some(&e), now);
                Err(Denied::Wait)
            }
        }
    }

    /// GitHub did not do what was asked for this repository: leave it alone for a while, as long as GitHub says or
    /// twice as long as the last time.
    fn unavailable(
        &mut self,
        repo: RepoId,
        error: Option<&sentinel_github::Error>,
        now: UnixMillis,
    ) {
        let asked = match error {
            Some(sentinel_github::Error::RateLimited { retry_after_ms }) => {
                retry_after_ms.unwrap_or(BACKOFF_MS)
            }
            _ => BACKOFF_MS,
        };
        let step = self
            .failing
            .get(&repo)
            .map_or(BACKOFF_MS, |(_, last)| last.saturating_mul(2))
            .clamp(BACKOFF_MS, MAX_BACKOFF_MS);
        self.failing
            .insert(repo, (now.0.saturating_add(step.max(asked)), step));
        self.tokens.remove(&repo);
        self.warn("runner_github_unavailable");
    }

    fn warn(&mut self, what: &'static str) {
        let now = UnixMillis::steady().0;
        if now.saturating_sub(self.warned_at) >= WARN_INTERVAL_MS {
            self.warned_at = now;
            tracing::warn!(event = what, "runner mode waits for GitHub and tries again");
        }
    }

    fn end(&self, inner: &Inner, lease: RunnerLeaseId, reason: &'static str) {
        if let Err(e) = inner.write_store(move |tx| leases::end(tx, lease, reason)) {
            inner.failed(false, "runner_end", &e);
        }
    }

    fn withdraw(&self, inner: &Inner, tenant: TenantId, repo: RepoId, reason: &'static str) {
        match inner.write_store(move |tx| leases::withdraw(tx, tenant, Some(repo), reason)) {
            Ok(true) => tracing::warn!(event = "runner_demand_withdrawn", repo = %repo, reason),
            Ok(false) => {}
            Err(e) => inner.failed(false, "runner_withdraw", &e),
        }
    }

    fn register(&mut self, inner: &Inner, now: UnixMillis) {
        let due = match inner.store.read(|c| leases::registering(c, READ)) {
            Ok(due) => due,
            Err(e) => return inner.failed(false, "runner_register", &e),
        };
        let mut asked = 0;
        for lease in due {
            if asked == REGISTER_BATCH {
                break;
            }
            let Some(peer) = inner.peer(lease.worker) else {
                if now.0.saturating_sub(lease.offered.0) >= ABSENT_MS {
                    self.end(inner, lease.id, WORKER_ABSENT);
                }
                continue;
            };
            let Ok(access) = self.access(inner, lease.tenant, lease.repo, now) else {
                continue;
            };
            asked += 1;
            if let Err(e) = self.register_one(inner, &peer, &lease, &access, now) {
                self.unavailable(lease.repo, e.as_ref(), now);
            } else {
                self.failing.remove(&lease.repo);
            }
        }
    }

    /// An error is GitHub's: with a cause when the call says one.
    fn register_one(
        &self,
        inner: &Inner,
        peer: &Peer,
        lease: &Registering,
        access: &Access,
        now: UnixMillis,
    ) -> Result<(), Option<sentinel_github::Error>> {
        let (app, token) = (&access.app, &access.token);
        let Some(scope) = access.scope() else {
            self.end(inner, lease.id, leases::UNBOUND);
            return Ok(());
        };
        let id = lease.id;
        let name = leases::runner_name(id);
        if lease.asked {
            // The first answer was lost and its configuration with it: a runner of that name can never start.
            if let Some(runner) = app.runner_named(token, &scope, &name)? {
                self.registered(inner, id, runner);
            }
            self.end(inner, id, leases::REGISTER_FAILED);
            return Ok(());
        }
        if !access.private()? {
            self.withdraw(inner, lease.tenant, lease.repo, leases::PUBLIC);
            return Ok(());
        }
        if let Scope::Organization(org) = scope
            && !app.group_excludes_public(token, org, self.group)?
        {
            tracing::error!(
                event = GROUP_PUBLIC,
                group = self.group,
                "the runner group admits public repositories: no runner is registered in it"
            );
            self.end(inner, id, GROUP_PUBLIC);
            return Err(None);
        }
        match inner.write_store(move |tx| leases::asking(tx, id, now)) {
            Ok(true) => {}
            // It ended meanwhile.
            Ok(false) => return Ok(()),
            Err(e) => {
                inner.failed(false, "runner_register", &e);
                return Ok(());
            }
        }
        let issued =
            app.generate_jitconfig(token, &scope, &name, self.group, &lease.class.to_string());
        let issued = match issued {
            Ok(issued) => issued,
            Err(Unregistered::Refused) => {
                self.end(inner, id, leases::REGISTER_FAILED);
                return Err(None);
            }
            Err(Unregistered::Unknown) => return Err(None),
        };
        self.registered(inner, id, issued.runner);
        inner
            .stats
            .runner_configured
            .fetch_add(1, Ordering::Relaxed);
        let config = ServerMessage::RunnerConfig {
            lease: *id.as_bytes(),
            config: SecretBytes::new(issued.encoded),
        };
        if peer.sender.send_sensitive(&config).is_err() {
            // It exists nowhere else, so this runner can never start.
            self.end(inner, id, leases::REGISTER_FAILED);
        }
        Ok(())
    }

    fn registered(&self, inner: &Inner, lease: RunnerLeaseId, runner: u64) {
        if let Err(e) = inner.write_store(move |tx| leases::registered(tx, lease, runner)) {
            inner.failed(false, "runner_register", &e);
        }
    }

    /// Offer queued jobs to every worker that can host them, in rounds, so a burst spreads over the fleet before any
    /// machine takes a second runner.
    fn place(&mut self, inner: &Inner, now: UnixMillis) {
        match inner.store.read(leases::demand) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => return inner.failed(true, "runner_place", &e),
        }
        let mut peers = inner.runner_hosts(now);
        let skip: Vec<RepoId> = self
            .failing
            .iter()
            .filter(|(_, (until, _))| *until > now.0)
            .map(|(repo, _)| *repo)
            .collect();
        let skip = Arc::new(skip);
        for _ in 0..PLACES_PER_WORKER {
            peers.retain(|(worker, peer)| {
                let (worker, skip) = (*worker, Arc::clone(&skip));
                let placed =
                    match inner.write_store(move |tx| leases::place(tx, worker, &skip, now)) {
                        Ok(Some(placed)) => placed,
                        Ok(None) => return false,
                        Err(e) => {
                            inner.failed(true, "runner_place", &e);
                            return false;
                        }
                    };
                // An offer that did not leave lapses like one nobody answered.
                let sent = offer(peer, &placed).is_ok();
                inner
                    .stats
                    .runner_placed
                    .fetch_add(u64::from(sent), Ordering::Relaxed);
                sent
            });
        }
    }

    /// Retire runners nobody handed a job. GitHub lets go first: a runner it no longer knows can get no job, and
    /// one it keeps has one, whose delivery is late.
    fn retire_idle(&mut self, inner: &Inner, now: UnixMillis) {
        let idle_ms = self.pace.idle_ms;
        let due = match inner.store.read(|c| leases::idle(c, now, idle_ms, READ)) {
            Ok(due) => due,
            Err(e) => return inner.failed(false, "runner_idle", &e),
        };
        let mut asked = 0;
        for idle in due {
            if asked == CHORE_BATCH {
                break;
            }
            let Ok(access) = self.access(inner, idle.tenant, idle.repo, now) else {
                continue;
            };
            asked += 1;
            let Some(scope) = access.scope() else {
                continue;
            };
            let (app, token) = (&access.app, &access.token);
            let let_go = match app.runner_standing(token, &scope, idle.runner) {
                Ok(Standing::Busy) => Ok(false),
                Ok(Standing::Gone) => Ok(true),
                Ok(Standing::Free) => app.remove_runner(token, &scope, idle.runner),
                Err(e) => Err(e),
            };
            match let_go {
                Ok(false) => {}
                Ok(true) => {
                    self.end(inner, idle.lease, leases::IDLE);
                    self.unregistered(inner, idle.lease, now);
                }
                Err(e) => self.unavailable(idle.repo, Some(&e), now),
            }
        }
    }

    fn unregister(&mut self, inner: &Inner, now: UnixMillis) {
        let due = match inner.store.read(|c| leases::to_unregister(c, READ)) {
            Ok(due) => due,
            Err(e) => return inner.failed(false, "runner_unregister", &e),
        };
        let mut asked = 0;
        for over in due {
            if asked == CHORE_BATCH {
                break;
            }
            let access = match self.access(inner, over.tenant, over.repo, now) {
                Ok(access) => access,
                Err(Denied::Wait) => continue,
                // GitHub forgets a runner that never comes back.
                Err(Denied::Unbound) => {
                    self.unregistered(inner, over.lease, now);
                    continue;
                }
            };
            asked += 1;
            let Some(scope) = access.scope() else {
                continue;
            };
            match access.app.remove_runner(&access.token, &scope, over.runner) {
                Ok(true) => self.unregistered(inner, over.lease, now),
                // Its job still runs as GitHub sees it, until GitHub notices the runner is gone.
                Ok(false) => {}
                Err(e) => self.unavailable(over.repo, Some(&e), now),
            }
        }
    }

    fn unregistered(&self, inner: &Inner, lease: RunnerLeaseId, now: UnixMillis) {
        match inner.write_store(move |tx| leases::unregistered(tx, lease, now)) {
            Ok(_) => {
                inner
                    .stats
                    .runner_unregistered
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => inner.failed(false, "runner_unregister", &e),
        }
    }

    /// Compare some repositories with GitHub, which does not redeliver what a stopped controller missed.
    fn reconcile(&mut self, inner: &Inner, now: UnixMillis) {
        if let Err(e) = inner.write_store(move |tx| leases::forget_stale(tx, now)) {
            inner.failed(false, "runner_reconcile", &e);
        }
        let after = self.after;
        let picked = inner.store.read(|c| {
            Ok((
                leases::waiting_repositories(c, UnixMillis(now.0 - OVERDUE_MS), RECONCILE_REPOS)?,
                leases::repositories(c, after, RECONCILE_REPOS)?,
            ))
        });
        let (mut picked, rotation) = match picked {
            Ok(picked) => picked,
            Err(e) => return inner.failed(false, "runner_reconcile", &e),
        };
        self.after = rotation
            .last()
            .filter(|_| rotation.len() == RECONCILE_REPOS as usize)
            .copied();
        for repo in rotation {
            if !picked.contains(&repo) {
                picked.push(repo);
            }
        }
        for (tenant, repo) in picked {
            let Ok(access) = self.access(inner, tenant, repo, now) else {
                continue;
            };
            if let Err(e) = self.compare(inner, tenant, repo, &access, now) {
                self.unavailable(repo, Some(&e), now);
            }
        }
    }

    fn compare(
        &self,
        inner: &Inner,
        tenant: TenantId,
        repo: RepoId,
        access: &Access,
        now: UnixMillis,
    ) -> sentinel_github::Result<()> {
        if !access.private()? {
            self.withdraw(inner, tenant, repo, leases::PUBLIC);
            return Ok(());
        }
        let Some((owner, name)) = github_owner_repo(&access.binding.remote) else {
            return Ok(());
        };
        let (app, token) = (&access.app, &access.token);
        let queued = app.queued_jobs(token, owner, name, RECONCILE_RUNS)?;
        for job in &queued {
            self.observe(inner, tenant, repo, job, now);
        }
        let unsettled = match inner
            .store
            .read(|c| leases::unsettled(c, tenant, repo, RECONCILE_JOBS))
        {
            Ok(unsettled) => unsettled,
            Err(e) => {
                inner.failed(false, "runner_reconcile", &e);
                return Ok(());
            }
        };
        for id in unsettled {
            if queued.iter().any(|job| job.id == id) {
                continue;
            }
            match app.job(token, owner, name, id)? {
                Some(job) => self.observe(inner, tenant, repo, &job, now),
                None => {
                    if let Err(e) =
                        inner.write_store(move |tx| jobs::forget(tx, tenant, repo, id, now))
                    {
                        inner.failed(false, "runner_reconcile", &e);
                    }
                }
            }
        }
        Ok(())
    }

    fn observe(&self, inner: &Inner, tenant: TenantId, repo: RepoId, job: &Job, now: UnixMillis) {
        let state = match job.status {
            Status::Queued => JobState::Queued,
            Status::InProgress => JobState::InProgress,
            Status::Completed => JobState::Completed,
            Status::Held => return,
        };
        let Labelled::Class(class) = RunnerClass::of_labels(job.labels.iter().map(String::as_str))
        else {
            return;
        };
        if state == JobState::Queued && !self.classes.contains(&class) {
            return;
        }
        let job = job.clone();
        let written = inner.write_store(move |tx| {
            jobs::observe(
                tx,
                tenant,
                repo,
                &Observed {
                    job: job.id,
                    run: job.run,
                    class,
                    state,
                    runner: job.runner.as_deref(),
                    conclusion: job.conclusion.as_deref(),
                },
                now,
            )
        });
        match written {
            Ok(true) => {
                inner.stats.runner_recovered.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false) => {}
            Err(e) => inner.failed(false, "runner_reconcile", &e),
        }
    }
}

impl Inner {
    /// The connected workers an offer may go to.
    fn runner_hosts(&self, now: UnixMillis) -> Vec<(WorkerId, Arc<Peer>)> {
        let resting = self.runners.get().map(|desk| {
            let mut resting = desk.resting.lock().unwrap_or_else(|p| p.into_inner());
            resting.retain(|_, until| *until > now.0);
            resting.keys().copied().collect::<HashSet<_>>()
        });
        self.fleet
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(worker, peer)| {
                peer.ranked() && !resting.as_ref().is_some_and(|r| r.contains(*worker))
            })
            .map(|(worker, peer)| (*worker, Arc::clone(peer)))
            .collect()
    }
}
