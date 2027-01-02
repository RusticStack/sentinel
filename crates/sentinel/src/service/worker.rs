//! The worker: an executor for jobs and one link to the controller.

use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool, mpsc},
    time::{Duration, Instant},
};

use sentinel_core::vital;
use sentinel_link::{address::Endpoint, session::Capacity};
use sentinel_worker::{
    attempt::Verdict,
    executor::{Executor, Notice},
    host::Selection,
    microvm::{
        Setup,
        net::Guard,
        windows::{Changed, Order, Windows},
    },
    podman::Network,
    room::Bound,
    runner::Sandbox,
};

use super::{
    Error,
    config::WorkerConfig,
    hex32, identity,
    supervisor::{self, Part, Reason, Supervisor},
};
use crate::worker_metrics::Metrics;

/// How the status line starts while the controller answers; the installer waits for it.
pub const CONNECTED: &str = "connected";
/// How long running jobs have to be handed back when the service stops, and how long everything has.
const JOBS_LIMIT: Duration = Duration::from_secs(20);
const STOP_LIMIT: Duration = Duration::from_secs(45);
/// How long a start waits for a worker process before it, which after an upgrade can still be ending.
const HANDOVER_LIMIT: Duration = STOP_LIMIT.saturating_add(Duration::from_secs(5));
/// The exit status of a worker its controller does not take. The service manager does not start it to be refused again.
const NOT_TAKEN: u8 = 3;

/// The words of Podman, Git or a runtime without what names somebody: addresses, images and hosts. A path on this machine
/// stays, because the worker's own names in it are random.
fn without_addresses(text: &str) -> String {
    let names = |word: &str| {
        !word.starts_with('/')
            && (word.contains(['/', '@'])
                || word.rsplit_once('.').is_some_and(|(host, last)| {
                    let last = last.split_once(':').map_or(last, |(last, _)| last);
                    host.ends_with(|c: char| c.is_ascii_alphanumeric())
                        && last.len() > 1
                        && last.bytes().all(|b| b.is_ascii_alphabetic())
                }))
    };
    text.split_inclusive(|c: char| c.is_whitespace() || "\"'`()[]{}<>,;=".contains(c))
        .map(|piece| {
            let word = piece
                .trim_end_matches(|c: char| c.is_whitespace() || "\"'`()[]{}<>,;=:.".contains(c));
            if names(word) {
                format!("(address){}", &piece[word.len()..])
            } else {
                piece.to_owned()
            }
        })
        .collect()
}

/// What `--check` says about this machine under this configuration.
pub fn describe(config: &WorkerConfig) -> Result<String, Error> {
    let setup = setup(config);
    let (virtualization, absent) = sentinel_worker::host::detect();
    let microvm = setup
        .as_ref()
        .map(|setup| match (setup.check(), virtualization.kvm) {
            (Ok(()), true) => "ready".to_owned(),
            (Ok(()), false) => format!(
                "unavailable: no usable /dev/kvm ({})",
                absent.as_ref().map_or("reason unknown", |a| a.0.as_str())
            ),
            (Err(why), _) => format!("unavailable: {why}"),
        });
    let selection = select(config, setup.as_ref())?;
    let windows = windows(config).map(|windows| {
        match windows.check(&config.common.data_dir, sentinel_core::UnixMillis::now()) {
            Ok(_) if selection.windows => " windows=ready".to_owned(),
            Ok(_) => " windows=unavailable: microVMs cannot run here".to_owned(),
            Err(why) => format!(" windows=unavailable: {why}"),
        }
    });
    let mut text = format!(
        "controller={} controller_fingerprint={}{}{}; {}",
        config.controller,
        hex32(&config.fingerprint),
        microvm.map_or_default(|status| format!(" microvm={status}")),
        windows.unwrap_or_default(),
        sentinel_worker::host::report(&selection, absent.as_ref())
    );
    let _ = write!(text, "\nmemory: {}", Bound::here());
    for fault in write_faults(&config.common.data_dir) {
        text.push_str("\nfault: ");
        text.push_str(&fault);
    }
    Ok(text)
}

fn write_faults(data_dir: &Path) -> Vec<String> {
    let uid = rustix::process::geteuid().as_raw();
    crate::host::disk::Waiting::at(data_dir, uid)
        .map_or_default(|waiting| waiting.faults(&mut crate::host::System))
}

pub fn run(config: &WorkerConfig, supervisor: &Supervisor) -> Result<(), Error> {
    sentinel_protocol::source::set_manual_destinations(config.manual_destinations.clone());
    let data_dir = &config.common.data_dir;
    // Before anything in it is read.
    if let Some(reason) = alone(data_dir, supervisor, HANDOVER_LIMIT)? {
        return reason.outcome();
    }
    let running = start(config)?;
    supervisor.started();
    let reason = supervisor.wait();
    stop(running, reason)
}

/// Makes this process the only worker in the data directory until it has ended: two would take each other's jobs for
/// leftovers and remove them. The lock is on the directory itself, so there is no file that a cleaning could take away,
/// and containers that share a volume see it too. The answer is why the process has to stop, when that comes first.
fn alone(
    data_dir: &Path,
    supervisor: &Supervisor,
    limit: Duration,
) -> Result<Option<Reason>, Error> {
    let failed = |error: std::io::Error| {
        Error::runtime(format!("cannot lock {}: {error}", data_dir.display()))
    };
    let lock = fs::File::open(data_dir).map_err(failed)?;
    let deadline = Instant::now() + limit;
    let mut told = false;
    loop {
        match lock.try_lock() {
            Ok(()) => {
                // What does not stop in time goes on in here after `run` has returned, so only the end of the process
                // gives the directory up.
                std::mem::forget(lock);
                return Ok(None);
            }
            Err(fs::TryLockError::Error(error)) => return Err(failed(error)),
            Err(fs::TryLockError::WouldBlock) => {}
        }
        if Instant::now() >= deadline {
            return Err(Error::runtime(format!(
                "another worker process runs in {}; stop it, or give this one a data directory of its own",
                data_dir.display()
            )));
        }
        if !told {
            told = true;
            supervisor.status("waiting for the worker process before this one to end");
            tracing::info!(
                event = "data_dir_in_use",
                limit_ms = limit.as_millis() as u64,
                "another worker process has the data directory; waiting for it to end"
            );
        }
        if let Some(reason) = supervisor.wait_at_most(Duration::from_millis(100)) {
            return Ok(Some(reason));
        }
    }
}

struct Running {
    handle: Arc<sentinel_link::worker::Handle>,
    link: std::thread::JoinHandle<sentinel_link::Result<()>>,
    executor: Executor,
}

/// Hands the jobs back while the session is up: their containers must be gone before the controller gives their room to
/// somebody else.
fn stop(running: Running, reason: Reason) -> Result<(), Error> {
    let (tell, told) = mpsc::channel();
    supervisor::stop(
        vec![Part::new("worker", move || {
            running.executor.shutdown(JOBS_LIMIT);
            running.handle.stop();
            let _ = tell.send(running.link.join());
        })],
        STOP_LIMIT,
    );
    let link = told.try_recv();
    tracing::info!(event = "link_stopped", joined = matches!(link, Ok(Ok(_))));
    match link {
        Ok(Ok(Err(error @ sentinel_link::Error::Rejected(_)))) => Err(Error {
            code: NOT_TAKEN,
            ..Error::runtime(error.to_string())
        }),
        Ok(Ok(Err(error))) => Err(Error::runtime(format!("the worker link failed: {error}"))),
        _ => reason.outcome(),
    }
}

fn setup(config: &WorkerConfig) -> Option<Setup> {
    config.microvm.as_ref().map(|files| Setup {
        monitor: sentinel_worker::microvm::Monitor::Firecracker(files.firecracker.clone()),
        kernel: files.kernel.clone(),
        agent: sentinel_worker::step_agent::program().to_owned(),
        guest_agent: None,
        snapshots: true,
        warm_up: None,
    })
}

fn windows(config: &WorkerConfig) -> Option<Windows> {
    let files = config.microvm.as_ref()?.windows.as_ref()?;
    Some(Windows {
        cloud_hypervisor: files.cloud_hypervisor.clone(),
        firmware: files.firmware.clone(),
        agent: files.agent.clone(),
        image: files.image.clone(),
        trial: files.trial,
    })
}

pub fn windows_image(
    config: &WorkerConfig,
    args: &crate::cli::WindowsImageArgs,
    interrupted: &AtomicBool,
) -> Result<(), Error> {
    let windows = windows(config).ok_or_else(|| {
        Error::config("the worker's configuration has no [microvm.windows], which names the files and the image")
    })?;
    if args.discard_activation {
        let discarded =
            sentinel_worker::microvm::windows::discard_activation(&config.common.data_dir)
                .map_err(|error| Error::runtime(error.to_string()))?;
        sentinel::outln!(
            "{}",
            if discarded {
                "the copy is gone, and its activation with it"
            } else {
                "no copy is kept"
            }
        );
        return Ok(());
    }
    if !args.accept_microsoft_terms && (!args.change || args.windows_updates || args.build_tools) {
        return Err(Error::config(
            "this installs Microsoft's software: read its terms, then add --accept-microsoft-terms",
        ));
    }
    let order = Order {
        name: args.name.clone().unwrap_or_else(|| windows.image.clone()),
        medium: args.medium.clone(),
        updates: args.windows_updates,
        build_tools: args.build_tools,
        rust: args.rust.clone(),
        more: args.script.clone(),
    };
    // As for a job: what is on this machine and beside it, and the controller, is out of reach.
    let guard = Guard {
        link: config
            .controller
            .resolve()
            .map_err(|error| Error::runtime(format!("the address of the controller: {error}")))?
            .into(),
        private: match &config.job_network {
            Network::Egress(guard) => Arc::clone(&guard.private),
            Network::None => Arc::default(),
        },
    };
    let mut say = |line: &str| sentinel::outln!("{line}");
    let root = &config.common.data_dir;
    if args.change {
        let done = windows
            .change(root, &order, &guard, &mut say, interrupted)
            .map_err(|error| Error::runtime(format!("the image is as it was: {error}")))?;
        for line in changed(&done) {
            sentinel::outln!("{line}");
        }
        return Ok(());
    }
    let image = windows
        .build(root, &order, &guard, &mut say)
        .map_err(|error| Error::runtime(error.to_string()))?;
    sentinel::outln!("image {} is ready", image.name);
    Ok(())
}

/// What a change of an image did.
fn changed(done: &Changed) -> Vec<String> {
    let (before, after) = (&done.before, &done.after);
    let list = |items: &[String]| match items {
        [] => "none".to_owned(),
        items => items.join(", "),
    };
    vec![
        format!("licence   {}", after.licence),
        format!("build     {}, before {}", after.build, before.build),
        format!("updates   {}", list(&done.updates)),
        format!(
            "tools     {}, before {}",
            list(&after.tools),
            list(&before.tools)
        ),
        format!(
            "image {} is changed: the next job starts from it, and the worker needs no restart",
            done.image.name
        ),
    ]
}

/// Detects the machine's virtualization and picks the default executor.
fn select(config: &WorkerConfig, setup: Option<&Setup>) -> Result<Selection, Error> {
    let (virtualization, absent) = sentinel_worker::host::detect();
    let microvm_ready = match setup {
        Some(setup) => setup.check(),
        None => Err("no [microvm] section in the worker configuration".to_owned()),
    };
    let selection = sentinel_worker::host::select(
        config.isolation,
        virtualization,
        absent.as_ref(),
        microvm_ready,
        // Whether its image takes jobs can change while the worker runs, so the link asks for that.
        config
            .microvm
            .as_ref()
            .is_some_and(|files| files.windows.is_some()),
    )
    .map_err(Error::config)?;
    tracing::info!(
        event = "runtime_selected",
        default = selection.default.as_str(),
        microvm = selection.microvm,
        kvm = virtualization.kvm,
        nested = virtualization.nested,
        kvm_absent = absent.as_ref().map(|a| a.0.as_str())
    );
    Ok(selection)
}

/// The whole machine, less what it needs for itself. How much of it the controller uses is decided there.
fn capacity(memory: &Bound) -> Capacity {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    Capacity {
        cpu_millis: cores * 1000,
        memory_bytes: memory.for_jobs(),
    }
}

/// How the worker has root's updater work, and hears of it.
struct Requests {
    /// The directory that the unit gives the service. None without the unit.
    dir: Option<std::path::PathBuf>,
    /// The directory where root says how updates went.
    said: std::path::PathBuf,
    unit: std::path::PathBuf,
    heard: std::sync::Mutex<Heard>,
}

#[derive(Default)]
struct Heard {
    /// When root wrote what `ended` is from.
    at: Option<std::time::SystemTime>,
    ended: Option<sentinel_protocol::update::Ended>,
}

impl Requests {
    fn new() -> Requests {
        Requests {
            dir: std::env::var_os("RUNTIME_DIRECTORY").map(Into::into),
            said: "/var/lib/sentinel-worker-update".into(),
            unit: std::path::Path::new("/etc/systemd/system")
                .join(sentinel_protocol::update::WORKER_UNIT),
            heard: std::sync::Mutex::default(),
        }
    }

    fn is_there(&self) -> bool {
        self.dir.is_some() && self.unit.exists()
    }
}

impl sentinel_worker::executor::Updater for Requests {
    fn ask(&self, request: sentinel_protocol::update::Request) {
        let Some(dir) = &self.dir else { return };
        tracing::info!(event = "update_asked", version = %request.version, "the controller wants this release here");
        if let Err(error) =
            crate::update::ask::leave(&dir.join(crate::update::ask::REQUEST), &request)
        {
            tracing::warn!(event = "update_not_asked", %error);
            let mut heard = self.heard.lock().unwrap_or_else(|p| p.into_inner());
            heard.ended = Some(sentinel_protocol::update::Ended {
                number: request.number,
                reason: format!("the worker cannot ask its machine for it: {error}"),
            });
        }
    }

    fn ended(&self) -> Option<sentinel_protocol::update::Ended> {
        use sentinel_protocol::update::{Ended, Phase};
        let mut heard = self.heard.lock().unwrap_or_else(|p| p.into_inner());
        // A file that is replaced there changes the directory.
        let at = fs::metadata(&self.said)
            .and_then(|found| found.modified())
            .ok();
        if at.is_some() && at != heard.at {
            heard.at = at;
            let newest = crate::update::ask::answers(&self.said).max_by_key(|said| said.request);
            heard.ended = newest.and_then(|status| {
                let failed = matches!(status.phase, Phase::Refused | Phase::Failed);
                let number = status.request.filter(|_| failed)?;
                Some(Ended {
                    number,
                    reason: status.message,
                })
            });
        }
        heard.ended.clone()
    }
}

fn start(config: &WorkerConfig) -> Result<Running, Error> {
    let data_dir = &config.common.data_dir;
    let identity = identity(data_dir, "worker")?;
    let worker = worker_id(data_dir)?;
    let status = Arc::new(Status::new(&config.controller));
    let dialed = sentinel_link::address::Dialed::default();
    // A job granted egress never reaches the controller's link.
    let network = match &config.job_network {
        Network::Egress(guard) => Network::Egress(Guard {
            link: dialed.clone(),
            private: Arc::clone(&guard.private),
        }),
        Network::None => Network::None,
    };
    let memory = Bound::here();
    if memory.by.is_some() {
        // The capacity the controller shows is then less than the machine, and nothing there says why.
        tracing::info!(event = "memory_limited", "memory: {memory}");
    }
    let capacity = capacity(&memory);
    let load = load_source();
    std::thread::sleep(LOAD_WINDOW);
    let profile = sentinel_protocol::negotiate::Profile {
        labels: config.labels.clone(),
        host_id: sentinel_link::session::host_id(),
        disk_bytes: sentinel_worker::executor::job_disk_room(disk_free(data_dir)),
        availability: sentinel_protocol::negotiate::Availability {
            images: Vec::new(),
            cache_bytes: 0,
            load_ns: load().unwrap_or(0),
            missing_images: Vec::new(),
        },
    };
    let mut capabilities = sentinel_protocol::negotiate::Capabilities::REQUIRED;
    if sentinel_worker::cache_reflink(data_dir) {
        capabilities = capabilities.union(sentinel_protocol::negotiate::Capabilities::REFLINK);
    }
    let setup = setup(config);
    let selection = select(config, setup.as_ref())?;
    capabilities = capabilities.union(sentinel_worker::host::capabilities(&selection));
    let updater = Requests::new();
    if updater.is_there() {
        capabilities = capabilities.union(sentinel_protocol::negotiate::Capabilities::UPDATES);
    }
    if selection.microvm && matches!(config.runner, Some((_, Sandbox::Microvm))) {
        capabilities =
            capabilities.union(sentinel_protocol::negotiate::Capabilities::MICROVM_RUNNERS);
    }
    let runtime = sentinel_worker::attempt::Runtime {
        default: Some(selection.default),
        microvm: setup.filter(|_| selection.microvm).map(Arc::new),
        windows: windows(config).filter(|_| selection.windows).map(Arc::new),
        overlays: false,
    };
    let settings = sentinel_link::worker::Config {
        controller: config.controller.clone(),
        dialed: dialed.clone(),
        server: sentinel_auth::secret::Digest(config.fingerprint),
        also_pinned: config
            .also_fingerprints
            .iter()
            .map(|f| sentinel_auth::secret::Digest(*f))
            .collect(),
        worker,
        hello: sentinel_protocol::negotiate::Hello {
            protocol_min: sentinel_protocol::negotiate::SUPPORTED_MIN,
            protocol_max: sentinel_protocol::negotiate::SUPPORTED_MAX,
            capabilities,
            arch: if cfg!(target_arch = "aarch64") {
                sentinel_protocol::negotiate::Arch::Aarch64
            } else {
                sentinel_protocol::negotiate::Arch::X86_64
            },
            software: format!("sentinel {}", env!("CARGO_PKG_VERSION")),
        },
        capacity,
        profile,
        remote_cache: true,
    };
    tracing::info!(
        event = "link_configured",
        controller = %config.controller,
        worker = %worker,
        cpu_millis = capacity.cpu_millis,
        memory_bytes = capacity.memory_bytes,
        labels = settings.profile.labels.len(),
        disk_bytes = settings.profile.disk_bytes
    );
    let handle = Arc::new(sentinel_link::worker::Handle::new());
    handle.set_load_source(load);
    let metrics = Arc::new(Metrics::default());
    let executor = executor(
        config,
        worker,
        network,
        runtime,
        &metrics,
        Arc::clone(&status),
    )?;
    executor.set_updater(Box::new(updater));
    if let Some(listen) = config.metrics_listen {
        let bound =
            crate::worker_metrics::serve(listen, Arc::clone(&metrics), data_dir.clone(), disk_free)
                .map_err(|error| {
                    Error::runtime(format!("cannot listen for metrics on {listen}: {error}"))
                })?;
        tracing::info!(event = "metrics_listening", address = %bound);
    }
    let peer = config.controller.to_string();
    let (jobs, grip) = (executor.clone(), Arc::clone(&handle));
    let events = metrics;
    let link = vital::spawn("sentinel-worker-link", move || {
        let outcome = sentinel_link::worker::run(
            settings,
            identity,
            &jobs,
            &grip,
                        &|event| match event {
                            sentinel_link::worker::Event::Connected { worker } => {
                                events.connected.store(true, std::sync::atomic::Ordering::Relaxed);
                                events.connects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                status.link(format!("{} to {peer}", CONNECTED));
                                tracing::info!(event = "link_connected", worker = %worker);
                            }
                            sentinel_link::worker::Event::Disconnected(error) => {
                                events.connected.store(false, std::sync::atomic::Ordering::Relaxed);
                                events.disconnects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                status.link(format!("retrying {peer}: {error}"));
                                tracing::warn!(event = "link_lost", error = %error);
                            }
                            sentinel_link::worker::Event::Backoff(wait) => {
                                tracing::info!(event = "link_backoff", wait_ms = wait.as_millis() as u64);
                            }
                        },
        );
        if let Err(error) = &outcome {
            tracing::error!(event = "link_failed", error = %error, "the controller will not take this worker, however often it asks");
        }
        outcome
    })
    .map_err(|error| Error::runtime(format!("cannot start the link thread: {error}")))?;
    Ok(Running {
        handle,
        link,
        executor,
    })
}

fn executor(
    config: &WorkerConfig,
    worker: sentinel_core::WorkerId,
    network: Network,
    runtime: sentinel_worker::attempt::Runtime,
    metrics: &Arc<Metrics>,
    status: Arc<Status>,
) -> Result<Executor, Error> {
    let counted = Arc::clone(metrics);
    let notify = move |notice: Notice| {
        counted.count(&notice);
        match notice {
            Notice::Ready { runtime, recovered } => {
                status.runtime(None);
                tracing::info!(
                    event = "executor_ready",
                    podman = %runtime.version,
                    oci_runtime = %runtime.oci_runtime,
                    cgroup_manager = %runtime.cgroup_manager,
                    leftovers = recovered.leftovers.len(),
                    containers_removed = recovered.containers_removed,
                    workspaces_removed = recovered.workspaces_removed
                );
                if !recovered.images_removed.is_empty() {
                    tracing::warn!(event = "unwritten_images_removed", images = %recovered.images_removed.join(", "), "these images came shortly before the machine stopped and may be damaged, so they were removed; the next job that needs one pulls it, and one that no registry has must be loaded again");
                }
                if let Some(error) = &recovered.layers_kept {
                    tracing::warn!(event = "container_layers_kept", error = %without_addresses(error), "what containers left on the disk before the machine started again could not be removed; the next start of the worker tries again");
                }
            }
            Notice::NotReady { error, retry } => {
                status.runtime(Some(error.clone()));
                tracing::warn!(event = "executor_unavailable", error = %without_addresses(&error), retry_ms = retry.as_millis() as u64, "this worker states no capacity and takes no work until this is resolved");
            }
            Notice::Started(attempt) => {
                tracing::info!(event = "attempt_started", attempt = %attempt);
            }
            Notice::Finished(attempt, verdict) => {
                // The class alone: the text can name an image, an address or what a step printed. The run shows it.
                let verdict = match &verdict {
                    Verdict::Passed => "passed",
                    Verdict::AllowedFailure => "allowed_failure",
                    Verdict::Failed(class, _) => class.as_str(),
                };
                tracing::info!(event = "attempt_finished", attempt = %attempt, verdict);
            }
            Notice::SpecRefused(attempt) => {
                tracing::warn!(event = "attempt_spec_refused", attempt = %attempt);
            }
            Notice::HandedBack(attempt) => {
                tracing::warn!(event = "attempt_handed_back", attempt = %attempt, "the attempt went back to the queue; no step of it had begun");
            }
            Notice::Stopped(attempt) => {
                tracing::info!(event = "attempt_stopped", attempt = %attempt);
            }
            Notice::Canceled { attempt, forced } => {
                tracing::info!(event = "attempt_canceled", attempt = %attempt, forced);
            }
            Notice::Abandoned {
                attempt,
                log_delivered,
            } => {
                tracing::warn!(event = "attempt_abandoned", attempt = %attempt, log_delivered, "left by the previous worker process; reconciled by the controller");
            }
            Notice::LeaseLost(attempts) => {
                tracing::warn!(event = "lease_lost", attempts = ?attempts, "no renewal before the deadline; attempts ended without a report");
            }
            Notice::MirrorsUnavailable(why) => {
                tracing::warn!(event = "mirrors_unavailable", reason = %without_addresses(&why), "checkouts will fetch directly for this process");
            }
            Notice::OtherBounds(found) => {
                tracing::warn!(event = "memory_bounds_overridden", %found, "something on this machine, such as a drop-in in /etc/systemd/user/sentinel-vm-.scope.d, replaces the memory bounds of jobs: they may be ended although their memory would do");
            }
            Notice::ColdStart { attempt, why } => {
                tracing::info!(event = "microvm_started_cold", attempt = %attempt, reason = %without_addresses(&why), "this job's microVM booted instead of starting from a snapshot; said once an hour for guests of the same kind");
            }
            Notice::Wiped => {
                tracing::info!(
                    event = "storage_wiped",
                    "what this machine kept before whether others can get root on it changed is gone"
                );
            }
            Notice::WipeFailed(why) => {
                tracing::error!(event = "storage_wipe_failed", reason = %without_addresses(&why), "no job is taken until what must not stay here is gone");
            }
            Notice::StillReadable => {
                tracing::error!(
                    event = "storage_still_readable",
                    "a file of an organization without a job is still open, so root can read what the organization keeps here; it is tried again every half minute"
                );
            }
            Notice::StillThere(why) => {
                tracing::error!(event = "storage_not_removed", reason = %without_addresses(&why), "something of an organization without a job, such as its private images, could not be removed, so root can read it; it is tried again every half minute");
            }
            Notice::KeepsNothing => {
                tracing::warn!(
                    event = "storage_not_encrypted",
                    "others have root on this machine and its file system cannot encrypt, so no cache is kept for the next job; docs/workers.md says how to change that"
                );
            }
            Notice::KeyRefused => {
                tracing::warn!(
                    event = "storage_key_refused",
                    "the kernel did not take an organization's key, so its caches here go with this job; the worker's account may have as many keys as kernel.keys.maxkeys says, and keys that jobs left count until the file system is mounted again"
                );
            }
            Notice::CachesCopied(why) => {
                tracing::warn!(
                    event = "caches_copied",
                    reason = %without_addresses(&why),
                    "the kernel does not show containers a cache through an overlay here, so each job in a container gets a copy, which takes as long as the cache is large"
                );
            }
            Notice::SpoolRefused { attempt, refused } => {
                tracing::warn!(event = "spool_refused", attempt = %attempt, cap = refused.cap, quota = refused.quota, low_space = refused.low_space, failed_writes = refused.failed, gap_limit = refused.gap_limit, "output the spool could not hold is declared as gaps in the attempt's log");
            }
            // Not `without_addresses`: the operator's own mirrors and proxies are what this line is for, and the image
            // is left out already.
            Notice::PullFailed(error) => {
                tracing::warn!(event = "image_pull_failed", %error, "an image could not be fetched; the job is told no more than concerns its image");
            }
            Notice::CachePublished { attempt, note } => {
                tracing::info!(event = "cache_published", attempt = %attempt, outcome = ?note.outcome);
            }
            Notice::CacheSwept(stats) => {
                tracing::info!(event = "cache_swept", stats = ?stats);
            }
            Notice::ImagesReclaimed(removed) => {
                tracing::info!(event = "images_reclaimed", removed);
            }
            Notice::FormerRemoved(removed) => {
                tracing::info!(event = "former_snapshots_removed", removed);
            }
            Notice::ImagesUnread(why) => {
                tracing::warn!(event = "images_unread", reason = %without_addresses(&why), "how much the images take is not known; none is removed until it is");
            }
            Notice::CostlyCacheHit {
                attempt,
                name: _,
                costly,
                stats,
            } => {
                tracing::warn!(event = "cache_costly_hit", attempt = %attempt, reason = costly.as_str(), copied_bytes = stats.copied_bytes, bytes = stats.bytes, lock_wait_ns = ?stats.lock_wait_ns, clone_ns = ?stats.clone_ns, "nominal hit paid rebuild-scale restore cost (docs/cache.md)");
            }
            Notice::Windows(Ok(())) => {
                tracing::info!(event = "windows_ready", "this worker takes Windows jobs");
            }
            Notice::Windows(Err(why)) => {
                tracing::warn!(event = "windows_refused", reason = %why, "this worker takes no Windows jobs");
            }
            Notice::WindowsNotActivated(why) => {
                tracing::warn!(event = "windows_not_activated", reason = %why, "the activation of the Windows image did not get to its end");
            }
            Notice::OfferRefused {
                attempt,
                free_bytes,
                floor_bytes,
            } => {
                tracing::warn!(event = "offer_refused_low_disk", attempt = %attempt, free_bytes, floor_bytes, "the data directory's disk is below the admission floor; offers are refused until it recovers");
            }
            Notice::ShutDown {
                ended,
                left,
                handed_back,
            } => {
                tracing::info!(event = "attempts_shut_down", ended, left, handed_back);
            }
            Notice::CleanupFailed {
                attempt,
                what,
                error,
            } => {
                tracing::warn!(event = "attempt_cleanup_failed", attempt = %attempt, what, error = %without_addresses(&error), "what the attempt left could not be removed; the worker retries while it runs, and what it takes stays held until it succeeds");
            }
            Notice::ContainerUnseen(attempt) => {
                tracing::warn!(event = "container_unseen", attempt = %attempt, "the cgroup of this job's container was not found; if its lease is lost, only Podman can end it");
            }
            Notice::SandboxStuck { attempt, error } => {
                tracing::warn!(event = "sandbox_stuck", attempt = %attempt, error = %without_addresses(&error), "the sandbox of this attempt could not be removed for ten minutes; its disk stays taken until it is");
            }
            Notice::RunnerStarted { lease, start } => {
                tracing::info!(
                    event = "runner_started",
                    lease = %lease,
                    mode = start.mode.as_str(),
                    ready_ns = start.ready_ns,
                    fallback = start.fallback.as_deref(),
                );
            }
            Notice::RunnerImageReady(took) => {
                tracing::info!(
                    event = "runner_image_ready",
                    took_ms = took.as_millis() as u64
                );
            }
            Notice::RunnerImageUnusable { error, retry } => {
                tracing::warn!(event = "runner_image_unusable", error = %without_addresses(&error), retry_secs = retry.as_secs(), "no runner can start from the configured image: this worker declines every runner offer");
            }
            Notice::RunnerEnded {
                lease,
                code,
                canceled,
            } => {
                tracing::info!(event = "runner_ended", lease = %lease, code = ?code, canceled);
            }
            Notice::RunnerFailed { lease, error } => {
                tracing::warn!(event = "runner_failed", lease = %lease, error = %without_addresses(&error), "a runner sandbox did not run to a clean end; its lease ends once nothing of it is left");
            }
            Notice::WorkspacesReaped(removed) => {
                tracing::info!(event = "workspaces_reaped", removed);
            }
            Notice::StorageUnmeasured {
                attempt,
                unreadable,
                timed_out,
            } => {
                tracing::warn!(event = "storage_unmeasured", attempt = %attempt, unreadable, timed_out, "the storage guard did not see all of the job's storage; its figures were lower bounds");
            }
            Notice::CacheFigures(_) => {}
            Notice::Availability(snapshot) => {
                tracing::info!(
                    event = "availability",
                    images_held = snapshot.images_held.len(),
                    images_in_flight = snapshot.images_in_flight,
                    cache_entries = snapshot.cache_entries,
                    cache_generations = snapshot.cache_generations,
                    cache_bytes = snapshot.cache_bytes,
                    truncated = snapshot.truncated
                );
            }
        }
    };
    let data_dir = &config.common.data_dir;
    let executor = Executor::start(data_dir.clone(), worker, notify, true)
        .map_err(|error| Error::runtime(format!("cannot start the executor: {error}")))?;
    let budgets = sentinel_worker::executor::StorageBudgets::sized(
        sentinel_worker::spool::filesystem_bytes(data_dir).unwrap_or(0),
    );
    tracing::info!(
        event = "worker_budgets",
        cache_bytes = budgets.cache_bytes,
        mirror_bytes = budgets.mirror_bytes,
        image_bytes = budgets.image_bytes
    );
    if let Some((file, missing)) = crate::host::disk::unreserved(data_dir) {
        tracing::warn!(
            event = "disk_not_reserved",
            file = %file.display(),
            missing_bytes = missing,
            "the file with the worker's file system is not fully reserved: if this machine's disk fills up, the file system is damaged; `sudo sentinel-worker upgrade` reserves it"
        );
    }
    for fault in write_faults(data_dir) {
        tracing::warn!(event = "writes_not_bounded", "{fault}");
    }
    executor.set_storage_budgets(budgets);
    executor.set_measured_disk(true);
    let private = match &network {
        Network::Egress(guard) => Some(guard.private.len()),
        Network::None => None,
    };
    let egress = private.is_some();
    executor.set_job_network(network);
    let (image, sandbox) = match &config.runner {
        Some((image, sandbox)) => (Some(image.clone()), *sandbox),
        None => (None, Sandbox::Container),
    };
    if image.is_some() && sandbox == Sandbox::Microvm && runtime.microvm.is_none() {
        tracing::warn!(
            event = "runner_microvm_unavailable",
            "runner.sandbox = \"microvm\" but the microVM setup is not ready: this worker declines every runner offer"
        );
    }
    executor.set_runtime(runtime);
    // Last of the settings: the first sweep waits for it.
    executor.set_runner_policy(sentinel_worker::runner::Policy {
        image: image.clone(),
        sandbox,
    });
    if let Some(private) = private {
        tracing::info!(
            event = "job_egress_enabled",
            private_networks = private,
            "jobs on this worker reach the internet, and of private networks only those job_private_networks names"
        );
    }
    if let Some(image) = image {
        tracing::info!(
            event = "runner_mode_configured",
            image = image.as_str(),
            sandbox = sandbox.as_str(),
            egress,
            "this worker starts one ephemeral GitHub Actions runner per leased job"
        );
        executor.prepare_runner_image();
    }
    if egress {
        let missing = sentinel_worker::microvm::net::missing_prerequisites();
        if !missing.is_empty() {
            tracing::warn!(
                event = "job_egress_unavailable",
                missing = %missing.join(", "),
                "jobs on this worker fail at their start until these are installed"
            );
        }
    }
    let _ = metrics.executor.set(executor.clone());
    Ok(executor)
}

fn disk_free(path: &Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return 0;
    };
    // SAFETY: `statvfs` is a plain C struct of integers, for which the
    // all-zero bit pattern is valid.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `stat` is a
    // writable, properly aligned statvfs.
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) } != 0 {
        return 0;
    }
    (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64)
}

/// The span `Availability::load_ns` counts busy time over.
const LOAD_WINDOW: Duration = Duration::from_millis(100);

/// The CPU time this host has spent busy since it booted, all cores together.
fn busy_time() -> Option<Duration> {
    const TICK_MS: u64 = 10;
    let text = fs::read_to_string("/proc/stat").ok()?;
    let mut ticks = text
        .lines()
        .next()?
        .strip_prefix("cpu")?
        .split_whitespace()
        .map_while(|value| value.parse::<u64>().ok());
    let [user, nice, system, _idle, _iowait, irq, softirq, steal] =
        std::array::from_fn(|_| ticks.next());
    let busy = user? + nice? + system? + irq? + softirq? + steal?;
    Some(Duration::from_millis(busy * TICK_MS))
}

/// Measures the host's load between calls, so a worker states how busy its machine is now and not how busy it was
/// when the worker started.
fn load_source() -> sentinel_link::session::LoadSource {
    let read = || busy_time().map(|busy| (Instant::now(), busy));
    let last = std::sync::Mutex::new(read());
    Arc::new(move || {
        let now = read()?;
        let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
        let since = *last.get_or_insert(now);
        let elapsed = now.0.duration_since(since.0);
        if elapsed < LOAD_WINDOW {
            return None;
        }
        *last = Some(now);
        Some(load_ns(now.1.saturating_sub(since.1), elapsed))
    })
}

/// Zero on the wire is "not measured", so an idle host states the least above it.
fn load_ns(busy: Duration, elapsed: Duration) -> u64 {
    let window = busy.as_nanos() * LOAD_WINDOW.as_nanos() / elapsed.as_nanos().max(1);
    u64::try_from(window).unwrap_or(u64::MAX).max(1)
}

#[cfg(test)]
mod load_tests {
    use super::*;

    #[test]
    fn a_reading_covers_the_time_since_the_last_one() {
        let second = Duration::from_secs(1);
        assert_eq!(
            load_ns(second * 6, second * 2),
            300_000_000,
            "three busy cores"
        );
        assert_eq!(load_ns(Duration::ZERO, second), 1, "idle is not unmeasured");

        let load = load_source();
        assert_eq!(load(), None, "nothing to compare with yet");
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(400) {
            std::hint::spin_loop();
        }
        assert!(load().unwrap() > 1);
        assert_eq!(load(), None, "the next reading starts over");
    }
}

/// What the service tells its manager. It is ready once it can run jobs; whether the controller answers is only
/// in the status line, or an outage of the controller would fail every worker that boots during it.
struct Status {
    notifier: crate::notify::Notifier,
    state: std::sync::Mutex<StatusState>,
}

struct StatusState {
    /// Why no job could run now.
    broken: Option<String>,
    link: String,
    announced: bool,
}

impl Status {
    fn new(controller: &Endpoint) -> Status {
        Status {
            notifier: crate::notify::Notifier::from_env(),
            state: std::sync::Mutex::new(StatusState {
                broken: Some("the container runtime has not been checked yet".into()),
                link: format!("connecting to {controller}"),
                announced: false,
            }),
        }
    }

    fn runtime(&self, broken: Option<String>) {
        self.update(|state| state.broken = broken);
    }

    fn link(&self, link: String) {
        self.update(|state| state.link = link);
    }

    fn update(&self, change: impl FnOnce(&mut StatusState)) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        change(&mut state);
        let mut message = String::new();
        if state.broken.is_none() && !state.announced {
            state.announced = true;
            message.push_str("READY=1\n");
        }
        message.push_str("STATUS=");
        match &state.broken {
            Some(why) => {
                message.push_str("cannot run jobs: ");
                message.push_str(&why.replace('\n', " "));
            }
            None => message.push_str(&state.link),
        }
        self.notifier.send(&message);
    }
}

/// Writes `worker.id` so that a reader sees all of it or none of it: staged beside it, flushed, renamed into
/// place, and the directory flushed. A torn file would fail every later start ("not a wrk_ identifier"), and
/// deleting it by hand mints a new id that no leftover container of the old one carries.
fn save_worker_id(path: &Path, id: sentinel_core::WorkerId) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut staged = path.as_os_str().to_owned();
    staged.push(".new");
    let staged = PathBuf::from(staged);
    // A leftover from a crashed start is never reused.
    match fs::remove_file(&staged) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged)?;
        file.write_all(format!("{id}\n").as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staged, path)
    })();
    if let Err(error) = written {
        let _ = fs::remove_file(&staged);
        return Err(error);
    }
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => fs::File::open(dir)?.sync_all(),
        _ => fs::File::open(".")?.sync_all(),
    }
}

fn worker_id(data_dir: &Path) -> Result<sentinel_core::WorkerId, Error> {
    let path = data_dir.join("worker.id");
    match sentinel::bounded::text(&path, 4 << 10) {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| Error::runtime("worker.id is not a wrk_ identifier")),
        Err(sentinel::bounded::ReadError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            let id = sentinel_core::WorkerId::new();
            save_worker_id(&path, id)
                .map_err(|error| Error::runtime(format!("cannot save worker.id: {error}")))?;
            Ok(id)
        }
        Err(error) => Err(Error::runtime(format!("cannot read worker.id: {error}"))),
    }
}

#[cfg(test)]
mod worker_id_tests {
    use super::*;

    fn id_of(dir: &Path) -> sentinel_core::WorkerId {
        match worker_id(dir) {
            Ok(id) => id,
            Err(error) => panic!("{}", error.message),
        }
    }

    #[test]
    fn an_error_is_logged_without_the_addresses_in_it() {
        for (text, logged) in [
            (
                "Error: initializing source docker://registry.example.org:5000/acme/app@sha256:ab: denied",
                "Error: initializing source (address): denied",
            ),
            (
                "dial tcp: lookup registry.example.org on 10.0.0.2:53: no such host",
                "dial tcp: lookup (address) on 10.0.0.2:53: no such host",
            ),
            (
                "unable to access 'https://git.example.org/acme/app.git/'",
                "unable to access '(address)'",
            ),
            (
                "remove /var/lib/sentinel/workspaces/att_1: io: Permission denied (os error 13).",
                "remove /var/lib/sentinel/workspaces/att_1: io: Permission denied (os error 13).",
            ),
        ] {
            assert_eq!(without_addresses(text), logged);
        }
    }

    #[test]
    fn the_worker_id_is_written_whole_with_no_staging_file_left() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let first = id_of(dir.path());
        let path = dir.path().join("worker.id");
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{first}\n"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "only worker.id remains: {names:?}");
        assert_eq!(id_of(dir.path()), first, "the id is stable across starts");
    }

    #[test]
    fn a_staging_file_from_a_crashed_start_neither_blocks_nor_leaks_into_the_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worker.id");
        // A crash between the staging write and the rename leaves a partial staged file and no worker.id.
        fs::write(dir.path().join("worker.id.new"), b"wrk_tor").unwrap();
        let id = id_of(dir.path());
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{id}\n"));
        assert!(!dir.path().join("worker.id.new").exists());
        assert_eq!(id_of(dir.path()), id);
    }

    #[test]
    fn a_failed_save_leaves_neither_worker_id_nor_a_staging_file() {
        let dir = tempfile::tempdir().unwrap();
        // The data directory is missing, so staging fails whoever runs the test.
        let gone = dir.path().join("absent");
        assert!(save_worker_id(&gone.join("worker.id"), sentinel_core::WorkerId::new()).is_err());
        assert!(!gone.exists());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_directory_is_taken_until_the_process_ends_and_refused_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = Supervisor::install("worker", Instant::now())
            .unwrap_or_else(|error| panic!("{}", error.message));
        let take = || alone(dir.path(), &supervisor, Duration::from_millis(150));
        let first = take().unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(first, None);
        let refused = take().expect_err("it is taken");
        assert_eq!(refused.code, 1);
        assert!(
            refused.message.contains("another worker process runs in"),
            "{}",
            refused.message
        );
    }
}
