//! The controller: what it needs, how its parts start, and how they stop.

use std::{fs, net::TcpListener, path::Path, sync::Arc, time::Duration};

use sentinel_store::{METADATA_FILE, Store, objects::Objects, settings, space};

use super::{
    Error,
    config::{Common, ServerConfig},
    hex32, identity,
    lanes::{self, GithubSlot},
    maintenance::Maintenance,
    supervisor::{self, Part, Supervisor},
};
use crate::{
    admin::socket::{Listener, Live},
    github_files, master_key,
};

/// How long the parts have to stop, how long of that a worker's session has to end, and how long the database has
/// afterwards. Together they stay below the unit's TimeoutStopSec.
const STOP_LIMIT: Duration = Duration::from_secs(15);
const SESSIONS_LIMIT: Duration = Duration::from_secs(2);
const STORE_LIMIT: Duration = Duration::from_secs(10);

/// A configuration whose every file was read and accepted. Nothing was changed for it.
pub struct Checked {
    config: ServerConfig,
    github: github_files::Files,
    mail: Option<Arc<sentinel_mail::Resend>>,
}

/// Reads everything the configuration names and the data directory may hold. What needs the database, whether the key
/// opens it for one, is judged at the start.
pub fn check(config: ServerConfig) -> Result<Checked, Error> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    if !std::env::split_paths(&path).any(|dir| dir.join("git").is_file()) {
        return Err(Error::config(
            "git is not on PATH; the controller runs it to resolve sources",
        ));
    }
    let data_dir = &config.common.data_dir;
    master_key::load(data_dir).map_err(Error::config)?;
    let github = github_files::load(data_dir).map_err(Error::config)?;
    let mail = config
        .mail
        .as_ref()
        .map(|(key_file, from)| {
            sentinel_mail::ApiKey::from_file(key_file)
                .map(|key| Arc::new(sentinel_mail::Resend::new(key, from.clone())))
                .map_err(|reason| Error::config(format!("[mail] {reason}")))
        })
        .transpose()?;
    Ok(Checked {
        config,
        github,
        mail,
    })
}

impl Checked {
    pub fn common(&self) -> &Common {
        &self.config.common
    }

    pub fn describe(&self) -> String {
        let config = &self.config;
        let mut text = format!("listen={} api_listen={}", config.listen, config.api_listen);
        if let Some(url) = &config.public_url {
            text.push_str(" public_url=");
            text.push_str(url);
        }
        text
    }
}

pub fn run(checked: Checked, supervisor: &Supervisor) -> Result<(), Error> {
    // Both addresses are claimed before the database is opened: a port another program has must not leave a migrated
    // database behind.
    let config = &checked.config;
    let cannot =
        |address| move |error| Error::runtime(format!("cannot listen on {address}: {error}"));
    let link = sentinel_link::controller::bind(config.listen).map_err(cannot(config.listen))?;
    let api = TcpListener::bind(config.api_listen).map_err(cannot(config.api_listen))?;
    supervisor.status("opening the database");
    let running = start(checked, link, api)?;
    supervisor.ready("serving");
    let reason = supervisor.wait();
    stop(running)?;
    reason.outcome()
}

struct Running {
    parts: Vec<Part>,
    store: Arc<Store>,
}

/// Every part is told at once, so the whole stop takes as long as its slowest part and never longer than the limit. A
/// part that is left behind can lose nothing: what counts is in the database, which goes last.
fn stop(running: Running) -> Result<(), Error> {
    supervisor::stop(running.parts, STOP_LIMIT);
    let drained = matches!(
        running.store.shutdown(STORE_LIMIT),
        sentinel_store::Shutdown::Drained
    );
    tracing::info!(event = "store_stopped", drained);
    if drained {
        return Ok(());
    }
    Err(Error::runtime(
        "the metadata store did not drain before its deadline",
    ))
}

fn open_store(data_dir: &Path) -> Result<Store, Error> {
    let path = data_dir.join(METADATA_FILE);
    let (store, snapshot) =
        sentinel_store::upgrade::open_upgrading(&path, sentinel_store::Durability::Full).map_err(
            |error| match error {
                sentinel_store::Error::AlreadyOwned => Error::runtime(format!(
                    "another process owns {}; one controller per data directory",
                    path.display()
                )),
                other => Error::runtime(format!("cannot open {}: {other}", path.display())),
            },
        )?;
    if let Some(snapshot) = &snapshot {
        tracing::info!(event = "schema_upgraded", schema = sentinel_store::schema::LATEST, snapshot = %snapshot.display(), "the database before this upgrade is kept for a rollback");
    }
    let database: u32 = store
        .read(|c| {
            Ok(
                c.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap_or(0);
    if database > sentinel_store::schema::LATEST {
        tracing::warn!(
            event = "schema_newer",
            database,
            binary = sentinel_store::schema::LATEST,
            "running on a database a newer release migrated; it declares itself readable by this one"
        );
    }
    Ok(store)
}

/// The log store and the object store, under the limits the settings and the disk give.
fn open_data(
    data_dir: &Path,
    store: &Store,
) -> Result<(Arc<sentinel_store::logs::LogStore>, Arc<Objects>), Error> {
    let logs = sentinel_store::logs::LogStore::open(data_dir.join(sentinel_store::logs::LOGS_DIR))
        .map_err(|error| Error::runtime(format!("cannot open the log store: {error}")))?;
    let total = space::total_bytes(data_dir).unwrap_or(0);
    let marks = space::default_watermarks(total);
    let admission = Arc::new(
        space::Admission::new(data_dir.to_owned(), marks)
            .map_err(|error| Error::runtime(format!("cannot measure the disk: {error}")))?,
    );
    admission.set_metadata_bytes(store.metadata_bytes());
    let limits = settings::start(store)
        .map_err(|error| Error::runtime(format!("cannot apply the settings: {error}")))?;
    tracing::info!(
        event = "storage_configured",
        filesystem_bytes = total,
        reserve_bytes = marks.reserve,
        low_watermark_bytes = marks.low,
        high_watermark_bytes = marks.high,
        quota_bytes = limits.quota_bytes,
        tenant_quota_bytes = limits.tenant_quota_bytes,
        personal_quota_bytes = limits.personal_quota_bytes,
        log_retention_ms = limits.log_retention_ms,
        artifact_retention_ms = limits.artifact_retention_ms,
    );
    logs.set_admission(Arc::clone(&admission));
    let objects = Objects::open(data_dir)
        .map_err(|error| Error::runtime(format!("cannot open the object store: {error}")))?;
    objects.set_admission(admission);
    objects.set_deployment(limits);
    let recovery = store
        .read(|conn| objects.recover(conn))
        .map_err(|error| Error::runtime(format!("cannot recover the object store: {error}")))?;
    if recovery.orphans.is_empty() && recovery.corrupt.is_empty() && recovery.missing.is_empty() {
        tracing::info!(event = "objects_recovered", staged = recovery.staged);
    } else {
        tracing::warn!(
            event = "objects_recovered",
            staged = recovery.staged,
            orphans = recovery.orphans.len(),
            corrupt = recovery.corrupt.len(),
            missing = recovery.missing.len(),
            "object store recovery found inconsistencies"
        );
    }
    let objects = Arc::new(objects);
    let swept = store
        .writer()
        .write({
            let objects = Arc::clone(&objects);
            move |tx| objects.sweep_uploads(tx, sentinel_core::UnixMillis::now())
        })
        .map_err(|error| Error::runtime(format!("cannot sweep expired uploads: {error}")))?;
    if swept > 0 {
        tracing::info!(event = "uploads_swept", expired = swept);
    }
    Ok((Arc::new(logs), objects))
}

fn start(checked: Checked, link: TcpListener, api: TcpListener) -> Result<Running, Error> {
    let Checked {
        config,
        github,
        mail,
    } = checked;
    let data_dir = &config.common.data_dir;
    let store = Arc::new(open_store(data_dir)?);
    let key = Arc::new(master_key::open(data_dir, &store).map_err(Error::config)?);
    let identity = identity(data_dir, "controller")?;
    let fingerprint = identity.fingerprint();
    let (logs, objects) = open_data(data_dir, &store)?;
    let github = github_files::in_force(github, &store, &key).map_err(Error::runtime)?;
    raise_descriptor_soft_limit();
    let controller = sentinel_link::controller::Controller::start_on(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        identity,
        link,
    )
    .map_err(|error| Error::runtime(format!("cannot start the worker link: {error}")))?;
    controller.set_storage_policy(sentinel_link::controller::StoragePolicy {
        interval_ms: 300_000,
    });
    let remote_cache = data_dir.join("remote-cache");
    fs::create_dir_all(&remote_cache).map_err(|error| {
        Error::runtime(format!("cannot create {}: {error}", remote_cache.display()))
    })?;
    controller.set_remote_cache_budget(sentinel_link::controller::default_remote_cache_budget(
        space::total_bytes(data_dir).unwrap_or(0),
    ));
    controller.set_remote_cache(remote_cache);
    if github.stored_ignored {
        tracing::warn!(
            event = "github_app_stored_ignored",
            "a GitHub App made with one-click setup is stored, but the GitHub files in the data directory take precedence"
        );
    }
    if let Some(app) = github.current.get() {
        controller.set_source_app(Arc::clone(app));
    }
    controller.set_source_key(Arc::clone(&key));
    controller.serve_runners(sentinel_link::runner::Pace::default());
    let reconciled = controller.reconciled();
    tracing::info!(
        event = "link_listening",
        addr = %controller.local_addr(),
        fingerprint = %hex32(&fingerprint.0),
        expired = reconciled.expired,
        lapsed = reconciled.lapsed,
        orphaned = reconciled.orphaned,
        "workers pin this fingerprint with their enrollment"
    );

    let resolver = Arc::new(
        sentinel_intake::Resolver::new(
            Arc::clone(&store),
            Some(Arc::clone(&key)),
            github.current.clone(),
            Arc::new(sentinel_intake::resolve::GitFetch),
            Arc::new(sentinel_intake::GitLister),
            data_dir.join("intake-work"),
            sentinel_intake::resolve::Config::default(),
        )
        .map_err(|error| Error::runtime(format!("cannot prepare intake-work: {error}")))?,
    );
    let intake = lanes::intake(&store, &resolver, controller.handle());
    let waker = intake.waker();
    let poll = lanes::poll(
        &store,
        &key,
        github.current.clone(),
        data_dir.join("poll-work"),
    )
    .map_err(|error| Error::runtime(format!("cannot prepare poll-work: {error}")))?;
    let schedules = lanes::schedules(&store, Arc::clone(&resolver));
    let slot = GithubSlot::default();
    let app = github.current.get().map(Arc::clone);
    tracing::info!(
        event = "github_configured",
        app = app.is_some(),
        webhooks = github.webhook_secret.is_some(),
        sign_in = github.sign_in.is_some(),
    );
    if let Some(app) = app {
        let lanes = lanes::Github::start(&store, app, config.public_url.clone());
        *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(lanes);
    }
    let on_activate = lanes::on_activate(
        &store,
        &slot,
        controller.handle(),
        config.public_url.clone(),
    );
    let mut parts = Vec::with_capacity(10);
    if let Some(backup) = &config.backup {
        let scheduler = sentinel_store::backup::Scheduler::new(
            Arc::clone(&store),
            Arc::clone(&objects),
            data_dir.clone(),
            backup.dir.clone(),
            env!("CARGO_PKG_VERSION").to_owned(),
        );
        objects.set_backups(Arc::clone(&scheduler) as Arc<dyn sentinel_store::backup::Control>);
        let thread = scheduler
            .start()
            .map_err(|error| Error::runtime(format!("cannot start backups: {error}")))?;
        tracing::info!(event = "backups_scheduled", dir = %backup.dir.display());
        parts.push(Part::new("backup", move || {
            scheduler.stop();
            let _ = thread.join();
        }));
    }
    sentinel_store::email::set_delivery(
        &store,
        mail.is_some(),
        config.public_url.as_deref(),
        sentinel_core::UnixMillis::now(),
    )
    .map_err(|error| Error::runtime(format!("cannot record mail delivery: {error}")))?;
    tracing::info!(event = "mail_configured", delivery = mail.is_some());
    if let Some(resend) = &mail {
        parts.push(Part::held("mail", lanes::mail(&store, &key, resend)));
    }
    announce_setup(data_dir, &store)?;
    let workers = config.workers.setup(
        config.public_url.as_deref(),
        controller.local_addr(),
        fingerprint,
    );
    for problem in workers.problems() {
        tracing::warn!(
            event = "worker_enrollment_unavailable",
            reason = problem.code(),
            "{}",
            problem.message()
        );
    }
    let server = sentinel_api::Server::start_on(
        api,
        sentinel_api::Config {
            listen: config.api_listen,
            store: Arc::clone(&store),
            logs: Arc::clone(&logs),
            objects: Arc::clone(&objects),
            controller: controller.handle(),
            secret_key: Some(Arc::clone(&key)),
            sessions: sentinel_store::local_auth::Policy::default(),
            github_webhook_secret: github.webhook_secret,
            intake: Some(waker),
            public_url: config.public_url.clone(),
            github_sign_in: github.sign_in,
            trusted_proxies: config.trusted_proxies.clone(),
        },
        sentinel_api::Options {
            worker_setup: Some(Arc::new(workers)),
            mail,
            // GitHub's real origins. Only a test supplies others.
            github_app: sentinel_api::GithubAppSetup {
                current: github.current.clone(),
                source: github.source,
                on_activate: Some(on_activate),
                ..sentinel_api::GithubAppSetup::default()
            },
            notices_every: None,
            outcomes_every: None,
            sources: Some(sentinel_api::Sources(resolver)),
        },
    )
    .map_err(|error| Error::runtime(format!("cannot start the API: {error}")))?;
    tracing::info!(event = "api_listening", addr = %server.local_addr(), issuer = %server.issuer());
    let maintenance = Maintenance::start(Arc::clone(&store), data_dir.clone())
        .map_err(|error| Error::runtime(format!("cannot start maintenance: {error}")))?;
    let admin = Listener::start(Live {
        data_dir: data_dir.clone(),
        store: Arc::clone(&store),
        objects,
    })
    .map_err(|error| Error::runtime(format!("cannot listen for admin commands: {error}")))?;
    parts.extend([
        Part::new("admin", move || admin.stop()),
        Part::new("api", move || server.shutdown()),
        Part::new("workers", move || {
            let drained = controller.shutdown(SESSIONS_LIMIT);
            tracing::info!(event = "link_stopped", sessions_drained = drained);
        }),
        Part::held("intake", intake),
        Part::held("poll", poll),
        Part::held("schedules", schedules),
        Part::new("github", move || {
            drop(slot.lock().unwrap_or_else(|p| p.into_inner()).take());
        }),
        Part::new("maintenance", move || maintenance.stop()),
    ]);
    Ok(Running { parts, store })
}

/// Raise the soft open-files limit once, at startup, to what the controller's session limit needs and never past the
/// hard limit, which stays as it was. The link library only reads the limit and sizes its session cap from it, so the
/// process-wide change is made here, by the one owner of the process, and a limit that stays too low is reported by
/// `Controller::start` with the numbers instead of being papered over.
fn raise_descriptor_soft_limit() {
    let need =
        sentinel_link::controller::descriptors_needed(sentinel_link::controller::MAX_SESSIONS)
            as libc::rlim_t;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable `rlimit` for the whole call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 || limit.rlim_cur >= need {
        return;
    }
    let raised = libc::rlimit {
        rlim_cur: need.min(limit.rlim_max),
        rlim_max: limit.rlim_max,
    };
    // SAFETY: `raised` is a valid `rlimit` that only moves the soft limit up to the hard one; failure leaves the
    // limit as it was.
    let raised_ok = raised.rlim_cur > limit.rlim_cur
        && unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0;
    tracing::info!(
        event = "descriptor_limit",
        soft = if raised_ok {
            raised.rlim_cur
        } else {
            limit.rlim_cur
        },
        hard = limit.rlim_max,
        needed = need,
        raised = raised_ok,
    );
}
fn announce_setup(data_dir: &Path, store: &Store) -> Result<(), Error> {
    let path = data_dir.join(sentinel_store::setup::TOKEN_FILE);
    let issued = sentinel_store::setup::issue(store, sentinel_core::UnixMillis::now())
        .map_err(|error| Error::runtime(format!("cannot issue the setup token: {error}")))?;
    let Some(token) = issued else {
        remove_setup_file(&path);
        return Ok(());
    };
    let mut text = String::new();
    token.expose(&mut text);
    write_owner_only(&path, text.as_bytes())
        .map_err(|error| Error::runtime(format!("cannot write {}: {error}", path.display())))?;
    // Logged on purpose: the token is readable only by whoever reads this host's console or data directory.
    tracing::warn!(
        event = "setup_required",
        token = %text,
        file = %path.display(),
        expires_in_secs = sentinel_store::setup::TOKEN_TTL_MS / 1000,
        "first-run setup is open: present this token to the setup wizard, or run `sentinel admin bootstrap` instead"
    );
    sentinel_auth::secret::wipe_string(&mut text);
    Ok(())
}

fn write_owner_only(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn remove_setup_file(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => tracing::info!(event = "setup_token_file_removed"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(event = "setup_token_file_remove_failed", error = %error);
        }
    }
}

pub fn retire_setup_file(store: &Store, data_dir: &Path) {
    let path = data_dir.join(sentinel_store::setup::TOKEN_FILE);
    if fs::symlink_metadata(&path).is_err() {
        return;
    }
    let live = store
        .read(|c| sentinel_store::setup::token_live(c, sentinel_core::UnixMillis::now()))
        .unwrap_or(true);
    if !live {
        remove_setup_file(&path);
    }
}
