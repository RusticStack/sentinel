//! TLS is the reverse proxy's job: the `__Host-` session cookie reaches a browser only over HTTPS or localhost.

mod actions_imports;
mod archive;
pub mod auth;
mod browser;
mod download_link;
mod error_line;
mod evidence;
mod excerpt;
mod first_pipeline;
mod github;
mod github_app;
mod hint;
mod http;
// Only on Linux does it ask the system for its interfaces.
#[cfg_attr(not(any(target_os = "linux", test)), expect(dead_code))]
mod interfaces;
mod login_guard;
mod markdown;
mod mcp;
mod metrics;
mod notices;
mod oauth;
mod outcomes;
mod preview;
mod reason;
mod recent;
mod refresh;
mod repositories;
mod routes;
mod secret_routes;
mod streams;
mod visits;
mod worker_setup;
mod workflows;

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use sentinel_core::{TenantId, UnixMillis, UserId, service_log::ServiceLog};
use sentinel_link::controller::Handle;
use sentinel_store::{Store, logs::LogStore, objects::Objects};

pub use github_app::{GithubAppSetup, OnActivate, put_in_force};
pub use oauth::limit::TrustedProxy;
pub use routes::updates::{Updater, shown as updates_shown};
pub use worker_setup::{
    Problem as WorkerSetupProblem, Settings as WorkerSetupSettings, WorkerSetup, archive_name,
};

pub const WORKERS: usize = 9;
pub const CONNECTIONS: usize = 64;
/// Connections one peer address (an IPv6 /64 counts as one) may hold; a configured reverse proxy is exempt.
pub const CONNECTIONS_PER_PEER: usize = 16;
pub const PUBLIC_BODIES: usize = 4;
/// Public body slots that clients behind a trusted proxy hold together; the rest are for direct clients.
pub const PROXY_BODIES: usize = 3;
/// The longest a client behind a trusted proxy holds a public body slot; direct clients have `public_body_time`.
pub const PROXY_BODY_TIME: Duration = Duration::from_secs(5);
const _: () = assert!(
    PROXY_BODIES >= 1 && PROXY_BODIES < PUBLIC_BODIES,
    "forwarded clients must leave a public body slot for direct ones"
);
pub const LOG_WAIT: Duration = Duration::from_secs(25);
/// Uploads and downloads at once. One organization never holds the last ([`Shares`]).
pub const TRANSFERS: usize = 4;
pub const SUBSCRIBERS: usize = 32;
pub const SUBSCRIBERS_PER_USER: usize = 8;
const _: () = assert!(
    SUBSCRIBERS_PER_USER >= 1 && SUBSCRIBERS_PER_USER < SUBSCRIBERS,
    "one user must leave a subscriber slot for others"
);
const _: () = assert!(
    CONNECTIONS - SUBSCRIBERS >= 16,
    "parked polls must leave connections for everything else"
);
/// Event streams open at once. They hold no connection slot, handler permit or thread, so the bound is on what they may
/// have waiting to be sent and on the reads one commit causes.
pub const STREAMS: usize = 512;
pub const STREAMS_PER_USER: usize = 32;
pub const RESERVED_HANDLERS: usize = WORKERS - TRANSFERS;
const _: () = assert!(
    RESERVED_HANDLERS >= 2,
    "keep handler permits for control requests"
);
/// Keeps a handler permit free for control requests: a third-party call past the budget is refused, never queued.
pub const OUTBOUND: usize = 1;
const _: () = assert!(
    WORKERS - TRANSFERS - 3 * OUTBOUND >= 1,
    "keep a handler permit for control requests"
);

#[derive(Default)]
pub(crate) struct Outbound(Arc<AtomicUsize>);

impl Outbound {
    pub(crate) fn take(&self) -> Option<routes::Slot> {
        routes::take_slot(&self.0, OUTBOUND)
    }
}

pub const MAX_UPLOAD_CHUNK: usize = 8 << 20;

pub struct Config {
    pub listen: SocketAddr,
    pub store: Arc<Store>,
    pub logs: Arc<LogStore>,
    pub objects: Arc<Objects>,
    pub controller: Handle,
    pub secret_key: Option<Arc<sentinel_auth::sealed::Key>>,
    pub sessions: sentinel_store::local_auth::Policy,
    pub intake: Option<sentinel_intake::Waker>,
    pub public_url: Option<String>,
    pub trusted_proxies: Vec<TrustedProxy>,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub mail: Option<Arc<sentinel_mail::Resend>>,
    /// The GitHub Apps in force and the one-click manifest flow ([`GithubAppSetup`]).
    pub github_app: GithubAppSetup,
    /// Who signs the tokens of workflow runs; a test has a GitHub of its own.
    pub actions_issuer: Option<String>,
    /// What a machine needs to become a worker of this controller.
    pub worker_setup: Option<Arc<WorkerSetup>>,
    /// How often the storage-notice pass looks for a threshold crossing (`notices::EVERY`); a test shortens it.
    pub notices_every: Option<std::time::Duration>,
    /// How often the test-outcome pass reads finished attempts' reports (`outcomes::EVERY`); a test shortens it.
    pub outcomes_every: Option<std::time::Duration>,
    /// Reads repositories; without it there are no excerpts and nothing to say of a repository's files.
    pub sources: Option<Sources>,
    /// Where the process keeps its last warnings and errors.
    pub service_log: Option<Arc<ServiceLog>>,
    /// What the machine has to update itself with.
    pub updater: Option<Updater>,
}

/// The intake's reader of source files, with the policy and the credentials it fetches a pipeline with.
#[derive(Clone)]
pub struct Sources(pub Arc<sentinel_intake::Resolver>);

impl std::fmt::Debug for Sources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sources")
    }
}

/// Requests that wait for a Git server, GitHub or a registry at once. They hold no handler permit while they wait.
/// One organization never holds the last ([`Shares`]).
pub(crate) const LOOKUPS: usize = 5;
/// People GitHub is confirming at once, bounded in the same way.
const EXCHANGES: usize = 4;
/// Previews of what a clean-up deletes, which read every log of an organization: one of each, and two in all, so that they
/// leave the readers to everybody else.
const PREVIEWS: usize = 2;

/// Slots that the organizations share. How long one is held is up to a client or to a server an organization named, so
/// no organization takes the last: there is always one that only another can have.
pub(crate) struct Shares {
    slots: usize,
    /// `None` is the platform itself, which holds no more than an organization.
    held: Mutex<Vec<Option<TenantId>>>,
}

impl Shares {
    pub(crate) fn new(slots: usize) -> Arc<Self> {
        Arc::new(Self {
            slots,
            held: Mutex::new(Vec::with_capacity(slots)),
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Vec<Option<TenantId>>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn take(self: &Arc<Self>, tenant: impl Into<Option<TenantId>>) -> Option<Share> {
        let tenant = tenant.into();
        let mut held = self.held();
        let own = held.iter().filter(|holder| **holder == tenant).count();
        if held.len() == self.slots || own + 1 == self.slots {
            return None;
        }
        held.push(tenant);
        Some(Share(Arc::clone(self), tenant))
    }
}

/// Given back when dropped.
pub(crate) struct Share(Arc<Shares>, Option<TenantId>);

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.0.held();
        if let Some(at) = held.iter().position(|holder| *holder == self.1) {
            held.swap_remove(at);
        }
    }
}

pub(crate) struct State {
    pub mail: Option<Arc<sentinel_mail::Resend>>,
    pub worker_setup: Option<Arc<WorkerSetup>>,
    pub updater: Option<Updater>,
    pub worker_downloads: Arc<AtomicUsize>,
    pub setup_mail: Outbound,
    pub setup_closed: AtomicBool,
    /// Until when (milliseconds since the first status request) the last store read of "setup is open" stands.
    pub setup_open_until: AtomicU64,
    pub store: Arc<Store>,
    pub logs: Arc<LogStore>,
    pub objects: Arc<Objects>,
    pub controller: Handle,
    pub secret_key: Option<Arc<sentinel_auth::sealed::Key>>,
    pub sessions: sentinel_store::local_auth::Policy,
    pub intake: Option<sentinel_intake::Waker>,
    pub transfers: Arc<Shares>,
    pub subscribers: Arc<Seats>,
    pub streams: Arc<streams::Streams>,
    pub stop: Arc<AtomicBool>,
    pub oauth: oauth::OAuthState,
    pub mcp_sessions: mcp::Sessions,
    pub github: github::Github,
    pub github_app: github_app::Runtime,
    pub actions: actions_imports::Runtime,
    pub trusted_proxies: Vec<TrustedProxy>,
    pub fetches: Outbound,
    pub logins: login_guard::LoginGuard,
    pub visits: visits::Visits,
    pub exchanges: Arc<Shares>,
    pub requests: metrics::Requests,
    pub refresh: refresh::Refresh,
    pub excerpts: excerpt::Excerpts,
    pub failures: routes::Failures,
    pub lookups: Arc<Shares>,
    pub previews: Arc<Shares>,
    pub sources: Option<Sources>,
    pub service_log: Arc<ServiceLog>,
    /// Shared with the intake, so a tag means one image to both.
    pub images: Arc<sentinel_intake::Images>,
}

/// Seats that waiting clients hold for as long as they like. What one more user may hold is always left by an
/// organization, which makes as many accounts for its services as it wants.
pub(crate) struct Seats {
    total: usize,
    per_user: usize,
    held: Mutex<Vec<(UserId, Option<TenantId>)>>,
    /// By [`SeatRefusal`].
    refused: [AtomicU64; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SeatRefusal {
    Full,
    UserFull,
    TenantFull,
}

impl SeatRefusal {
    pub(crate) const LIMITS: [(Self, &str); 3] = [
        (Self::Full, "all"),
        (Self::UserFull, "user"),
        (Self::TenantFull, "organization"),
    ];
}

impl Seats {
    pub(crate) fn new(total: usize, per_user: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_user,
            held: Mutex::default(),
            refused: Default::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<(UserId, Option<TenantId>)>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn held(&self) -> usize {
        self.lock().len()
    }

    pub(crate) fn refused(&self, limit: SeatRefusal) -> u64 {
        self.refused[limit as usize].load(Ordering::Relaxed)
    }

    /// `tenant` is whose data is waited for, or whose the credential is; `None` for a person who waits for all of theirs.
    pub(crate) fn take(
        self: &Arc<Self>,
        user: UserId,
        tenant: Option<TenantId>,
    ) -> Result<Seat, SeatRefusal> {
        self.seat(user, tenant)
            .inspect_err(|limit| _ = self.refused[*limit as usize].fetch_add(1, Ordering::Relaxed))
    }

    fn seat(self: &Arc<Self>, user: UserId, tenant: Option<TenantId>) -> Result<Seat, SeatRefusal> {
        let mut held = self.lock();
        if held.len() >= self.total {
            return Err(SeatRefusal::Full);
        }
        if held.iter().filter(|(holder, _)| *holder == user).count() >= self.per_user {
            return Err(SeatRefusal::UserFull);
        }
        let own = held
            .iter()
            .filter(|(_, of)| tenant.is_some() && *of == tenant);
        if own.count() >= self.total - self.per_user {
            return Err(SeatRefusal::TenantFull);
        }
        held.push((user, tenant));
        Ok(Seat {
            table: Arc::clone(self),
            holder: (user, tenant),
        })
    }
}

/// Given back when dropped.
pub(crate) struct Seat {
    table: Arc<Seats>,
    holder: (UserId, Option<TenantId>),
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut held = self.table.lock();
        if let Some(at) = held.iter().position(|holder| *holder == self.holder) {
            held.swap_remove(at);
        }
    }
}

pub struct Server {
    addr: SocketAddr,
    issuer: String,
    /// Before `conns`, which cuts what is open: the streams get a last word first.
    streams: Goodbye,
    conns: http::Conns,
}

struct Goodbye(Arc<streams::Streams>);

impl Drop for Goodbye {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Server {
    pub fn start(config: Config) -> std::io::Result<Server> {
        Server::start_with(config, Options::default())
    }

    pub fn start_with(config: Config, options: Options) -> std::io::Result<Server> {
        let listener = std::net::TcpListener::bind(config.listen)?;
        Server::start_on(listener, config, options)
    }

    /// Starts on a socket the caller bound to `config.listen`, so that a process can claim its address before it
    /// changes anything.
    pub fn start_on(
        listener: std::net::TcpListener,
        config: Config,
        options: Options,
    ) -> std::io::Result<Server> {
        let addr = listener.local_addr()?;
        let issuer = match &config.public_url {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => format!("http://{addr}"),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let proxies = config.trusted_proxies.clone();
        let github = github::Github::new(options.github_app.apps.clone(), &issuer);
        let github_app = github_app::Runtime::new(
            options.github_app,
            config
                .public_url
                .as_deref()
                .map(|url| url.trim_end_matches('/')),
        );
        let refresh = refresh::Refresh::start(Arc::downgrade(&config.store))?;
        notices::start(
            Arc::downgrade(&config.store),
            Arc::clone(&config.objects),
            config.secret_key.clone(),
            options.notices_every.unwrap_or(notices::EVERY),
        )?;
        outcomes::start(
            Arc::downgrade(&config.store),
            Arc::clone(&config.logs),
            Arc::clone(&config.objects),
            options.outcomes_every.unwrap_or(outcomes::EVERY),
        )?;
        let streams = Arc::new(streams::Streams::start(
            Arc::clone(&config.store),
            Arc::clone(&config.logs),
            Arc::clone(&config.objects),
            streams::Tune::DEFAULT,
        )?);
        let goodbye = Goodbye(Arc::clone(&streams));
        let images = options.sources.as_ref().map_or_else(
            || Arc::new(sentinel_intake::Images::of_store(Arc::clone(&config.store))),
            |sources| Arc::clone(sources.0.images()),
        );
        let state = Arc::new(State {
            mail: options.mail,
            worker_setup: options.worker_setup,
            updater: options.updater,
            worker_downloads: Arc::default(),
            setup_mail: Outbound::default(),
            setup_closed: AtomicBool::new(false),
            setup_open_until: AtomicU64::new(0),
            store: config.store,
            logs: config.logs,
            objects: config.objects,
            controller: config.controller,
            secret_key: config.secret_key,
            sessions: config.sessions,
            intake: config.intake,
            transfers: Shares::new(TRANSFERS),
            subscribers: Seats::new(SUBSCRIBERS, SUBSCRIBERS_PER_USER),
            streams,
            stop: Arc::clone(&stop),
            oauth: oauth::OAuthState::new(issuer.clone()),
            mcp_sessions: mcp::Sessions::default(),
            github,
            github_app,
            actions: actions_imports::Runtime::new(options.actions_issuer.as_deref()),
            trusted_proxies: config.trusted_proxies,
            fetches: Outbound::default(),
            logins: login_guard::LoginGuard::default(),
            visits: visits::Visits::default(),
            exchanges: Shares::new(EXCHANGES),
            requests: metrics::Requests::default(),
            refresh,
            lookups: Shares::new(LOOKUPS),
            previews: Shares::new(PREVIEWS),
            images,
            failures: routes::Failures::default(),
            excerpts: excerpt::Excerpts::new(options.sources.clone()),
            sources: options.sources,
            service_log: options
                .service_log
                .unwrap_or_else(|| Arc::new(ServiceLog::new(UnixMillis::now()))),
        });
        let conns = http::listen(
            listener,
            Arc::new(move |request| routes::handle(&state, request)),
            stop,
            http::Tune::DEFAULT,
            proxies,
        )?;
        Ok(Server {
            addr,
            issuer,
            streams: goodbye,
            conns,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn shutdown(self) {
        drop(self.streams);
        self.conns.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_organization_never_takes_the_last_slot() {
        let previews = Shares::new(PREVIEWS);
        let (a, b, c) = (TenantId::new(), TenantId::new(), TenantId::new());
        let held = [previews.take(a), previews.take(b)];
        assert!(held.iter().all(Option::is_some));
        assert!(previews.take(c).is_none(), "two in all");
        drop(held);
        let _held = previews.take(a);
        assert!(previews.take(a).is_none(), "one of each");
        assert!(previews.take(b).is_some());

        let shares = Shares::new(3);
        let (one, other) = (TenantId::new(), TenantId::new());
        let first = shares.take(one).unwrap();
        let _second = shares.take(one).unwrap();
        assert!(shares.take(one).is_none());
        let _third = shares.take(other).unwrap();
        assert!(shares.take(other).is_none(), "all are taken");
        drop(first);
        assert!(shares.take(one).is_some());
    }

    #[test]
    fn outbound_calls_are_capped_without_queueing() {
        let outbound = Outbound::default();
        let first = outbound.take().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| assert!(outbound.take().is_none()));
            }
        });
        drop(first);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = outbound.take().unwrap();
            panic!("the call failed");
        }));
        assert!(unwound.is_err());
        assert!(outbound.take().is_some());
    }
}
