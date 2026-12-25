//! TLS is the reverse proxy's job: the `__Host-` session cookie reaches a browser only over HTTPS or localhost.

mod archive;
pub mod auth;
mod download_link;
mod evidence;
mod first_pipeline;
mod github;
mod github_app;
mod http;
mod interfaces;
mod login_guard;
mod mcp;
mod metrics;
mod notices;
mod oauth;
mod outcomes;
mod preview;
mod refresh;
mod repositories;
mod routes;
mod secret_routes;
mod streams;
mod worker_setup;
mod workflows;

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize},
    },
    time::Duration,
};

use sentinel_core::{RunnerClass, UserId};
use sentinel_link::controller::Handle;
use sentinel_store::{Store, logs::LogStore, objects::Objects};

pub use github::GithubSignIn;
pub use github_app::{Activation, AppSource, GithubAppSetup, OnActivate};
pub use oauth::limit::TrustedProxy;
pub use worker_setup::{
    Problem as WorkerSetupProblem, Settings as WorkerSetupSettings, WorkerSetup, archive_name,
};

pub const WORKERS: usize = 8;
pub const CONNECTIONS: usize = 64;
/// Connections one peer address (an IPv6 /64 counts as one) may hold; a configured reverse proxy is exempt.
pub const CONNECTIONS_PER_PEER: usize = 16;
pub const PUBLIC_BODIES: usize = 4;
/// Public body slots that clients behind a trusted proxy hold together; the rest are for direct clients.
pub const PROXY_BODIES: usize = 3;
/// The longest a client behind a trusted proxy holds a public body slot (direct clients: 10 s).
pub const PROXY_BODY_TIME: Duration = Duration::from_secs(5);
const _: () = assert!(
    PROXY_BODIES >= 1 && PROXY_BODIES < PUBLIC_BODIES,
    "forwarded clients must leave a public body slot for direct ones"
);
pub const LOG_WAIT: Duration = Duration::from_secs(25);
pub const TRANSFERS: usize = 3;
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
    WORKERS - TRANSFERS - 4 * OUTBOUND >= 1,
    "keep a handler permit for control requests"
);

#[derive(Default)]
pub(crate) struct Outbound(AtomicUsize);

pub(crate) struct OutboundSlot<'a>(&'a AtomicUsize);

impl Drop for OutboundSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl Outbound {
    pub(crate) fn take(&self) -> Option<OutboundSlot<'_>> {
        use std::sync::atomic::Ordering;
        let mut held = self.0.load(Ordering::Acquire);
        loop {
            if held >= OUTBOUND {
                return None;
            }
            match self
                .0
                .compare_exchange_weak(held, held + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(OutboundSlot(&self.0)),
                Err(next) => held = next,
            }
        }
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
    pub github_webhook_secret: Option<Arc<[u8]>>,
    pub intake: Option<sentinel_intake::Waker>,
    pub public_url: Option<String>,
    pub github_sign_in: Option<GithubSignIn>,
    pub trusted_proxies: Vec<TrustedProxy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoJoinRule {
    pub domain: String,
    pub organization: String,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub auto_join: Vec<AutoJoinRule>,
    pub mail: Option<Arc<sentinel_mail::Resend>>,
    /// The GitHub App in force and the one-click manifest flow ([`GithubAppSetup`]).
    pub github_app: GithubAppSetup,
    /// What a machine needs to become a worker of this controller.
    pub worker_setup: Option<Arc<WorkerSetup>>,
    /// The runner-mode classes this deployment serves (`runner-classes.json`).
    pub runner_classes: Arc<[RunnerClass]>,
    /// How often the storage-notice pass looks for a threshold crossing (default 60 s); a test shortens it.
    pub notices_every: Option<std::time::Duration>,
    /// How often the test-outcome pass reads finished attempts' reports (default 60 s); a test shortens it.
    pub outcomes_every: Option<std::time::Duration>,
    /// Reads repositories; without it there is nothing to say of a repository's files.
    pub sources: Option<Sources>,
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
const LOOKUPS: usize = 4;

pub(crate) struct Lookup(Arc<AtomicUsize>);

impl Lookup {
    pub(crate) fn take(held: &Arc<AtomicUsize>) -> Option<Lookup> {
        use std::sync::atomic::Ordering;
        held.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < LOOKUPS).then_some(n + 1)
        })
        .ok()?;
        Some(Lookup(Arc::clone(held)))
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

pub(crate) struct State {
    pub auto_join: Vec<AutoJoinRule>,
    pub runner_classes: Arc<[RunnerClass]>,
    pub mail: Option<Arc<sentinel_mail::Resend>>,
    pub worker_setup: Option<Arc<WorkerSetup>>,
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
    /// Set at most once: at start, or when a manifest conversion puts a new App in force.
    pub github_webhook_secret: std::sync::OnceLock<Arc<[u8]>>,
    pub intake: Option<sentinel_intake::Waker>,
    pub transfers: Arc<AtomicUsize>,
    pub subscribers: Subscribers,
    pub streams: Arc<streams::Streams>,
    pub stop: Arc<AtomicBool>,
    pub oauth: oauth::OAuthState,
    pub mcp_sessions: mcp::Sessions,
    pub github: std::sync::OnceLock<github::Github>,
    pub github_app: github_app::Runtime,
    pub trusted_proxies: Vec<TrustedProxy>,
    pub fetches: Outbound,
    pub logins: login_guard::LoginGuard,
    pub exchanges: Outbound,
    pub requests: metrics::Requests,
    pub refresh: refresh::Refresh,
    pub lookups: Arc<AtomicUsize>,
    pub sources: Option<Sources>,
    /// Shared with the intake, so a tag means one image to both.
    pub images: Arc<sentinel_intake::Images>,
}

impl State {
    /// The Git servers the deployment's own policy approves.
    pub(crate) fn destinations(&self) -> Arc<[String]> {
        self.sources
            .as_ref()
            .map_or_else(Arc::default, |sources| Arc::clone(sources.0.destinations()))
    }
}

#[derive(Default)]
pub(crate) struct Subscribers {
    held: Mutex<[(Option<UserId>, u8); SUBSCRIBERS]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubscriberRefusal {
    Full,
    UserFull,
}

impl Subscribers {
    pub(crate) fn held(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(_, n)| usize::from(*n))
            .sum()
    }

    pub(crate) fn take(&self, user: UserId) -> Result<Subscriber<'_>, SubscriberRefusal> {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        let total: usize = held.iter().map(|(_, n)| usize::from(*n)).sum();
        if total >= SUBSCRIBERS {
            return Err(SubscriberRefusal::Full);
        }
        let entry = match held.iter().position(|(u, _)| *u == Some(user)) {
            Some(i) => i,
            None => held
                .iter()
                .position(|(_, n)| *n == 0)
                .ok_or(SubscriberRefusal::Full)?,
        };
        let (holder, count) = &mut held[entry];
        if usize::from(*count) >= SUBSCRIBERS_PER_USER {
            return Err(SubscriberRefusal::UserFull);
        }
        *holder = Some(user);
        *count += 1;
        Ok(Subscriber { table: self, user })
    }

    fn release(&self, user: UserId) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((holder, count)) = held.iter_mut().find(|(u, _)| *u == Some(user)) {
            *count -= 1;
            if *count == 0 {
                *holder = None;
            }
        }
    }
}

pub(crate) struct Subscriber<'a> {
    table: &'a Subscribers,
    user: UserId,
}

impl Drop for Subscriber<'_> {
    fn drop(&mut self) {
        self.table.release(self.user);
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
        let addr = listener.local_addr()?;
        let issuer = match &config.public_url {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => format!("http://{addr}"),
        };
        let github = config
            .github_sign_in
            .map(|sign_in| github::Github::new(sign_in, &issuer))
            .transpose()
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("GitHub sign-in: {e}"),
                )
            })?;
        let stop = Arc::new(AtomicBool::new(false));
        let proxies = config.trusted_proxies.clone();
        let github = github.map(std::sync::OnceLock::from).unwrap_or_default();
        let github_webhook_secret = config
            .github_webhook_secret
            .map(std::sync::OnceLock::from)
            .unwrap_or_default();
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
            streams::Tune::DEFAULT,
        )?);
        let goodbye = Goodbye(Arc::clone(&streams));
        let state = Arc::new(State {
            auto_join: options.auto_join,
            runner_classes: options.runner_classes,
            mail: options.mail,
            worker_setup: options.worker_setup,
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
            github_webhook_secret,
            intake: config.intake,
            transfers: Arc::new(AtomicUsize::new(0)),
            subscribers: Subscribers::default(),
            streams,
            stop: Arc::clone(&stop),
            oauth: oauth::OAuthState::new(issuer.clone()),
            mcp_sessions: mcp::Sessions::default(),
            github,
            github_app,
            trusted_proxies: config.trusted_proxies,
            fetches: Outbound::default(),
            logins: login_guard::LoginGuard::default(),
            exchanges: Outbound::default(),
            requests: metrics::Requests::default(),
            refresh,
            lookups: Arc::default(),
            images: options
                .sources
                .as_ref()
                .map_or_else(Arc::default, |sources| Arc::clone(sources.0.images())),
            sources: options.sources,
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

    /// Whether connections are still accepted. The acceptor ends before a shutdown only by a panic.
    pub fn running(&self) -> bool {
        self.conns.running()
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
