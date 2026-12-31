//! The services of a job: containers beside it in one Podman pod. They share its network, so the job reaches each on
//! its own ports, and the pod's cgroup, which holds all of them together to the job's limits. The pod is started while
//! the job's checkout and image are still on their way. What a service writes counts against the job's disk, the volumes
//! of its image against the job's memory, and all of it goes with the pod.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use sentinel_core::{AttemptId, FailureClass, WorkerId};
use sentinel_pipeline::schema::{AFTER_FAILURE_SECS, MAX_FINALIZE_SECS};
use sentinel_protocol::{agent::HOST_NAME, logs::SERVICE_LOG};

use crate::{
    Error, Result,
    attempt::Cancel,
    images::Images,
    memory::{self, Relief},
    podman::{self, CONTAINER_START_TIMEOUT, Limits, Mount, Network, Store},
    process,
    quota::{Guard, Roots},
    step_agent,
};

/// How often a wait looks at the attempt's cancellation.
const POLL: Duration = Duration::from_millis(50);
/// The lines of a service's log that a failed job shows.
const LOG_LINES: &str = "50";
/// How long a service may wait for the job's own checkout, images and caches before the first step.
const PREPARATION_SECS: u64 = 60 * 60;
/// Where a service finds the script that waits for it to be ready.
const READY_MOUNT: &str = "/.sentinel-ready";
/// What one service keeps of its log, in memory.
const LOG_BYTES: &str = "max-size=1mb";
/// Runs the health check until it succeeds, and says when it begins and when it is done: Podman can take long before the
/// one and after the other. Not every image has a `sleep` that takes fractions.
const UNTIL_READY: &str = r#"echo '?'; until (eval "$check") </dev/null >/dev/null 2>&1; do sleep 0.05 2>/dev/null || sleep 1; done; echo '!'"#;
const READY: u8 = b'!';
/// What `podman exec` exits with when it failed itself: 125 as documented, and 255 when it had the container already, as
/// with a full disk or without its monitor.
const PODMAN_FAILED: [i32; 2] = [125, 255];

/// One service as the worker runs it.
#[derive(Clone, Debug)]
pub struct Wanted {
    pub name: String,
    /// Pinned to a digest.
    pub image: String,
    pub env: Vec<(String, String)>,
    /// The image's own when empty.
    pub command: Vec<String>,
    pub ready: Option<String>,
    /// How long the health check may say no.
    pub timeout: Duration,
}

/// What every service of an attempt is started with.
pub struct Setting {
    pub worker: WorkerId,
    pub attempt: AttemptId,
    pub tenant: [u8; 16],
    pub store: Store,
    pub network: Network,
    /// For the pod as a whole.
    pub limits: Limits,
    pub images: Images,
    pub authfile: PathBuf,
    pub credential: [u8; 32],
    /// The `/etc/hosts` that names the services.
    pub hosts: Mount,
    /// [`podman::system_mounts`]
    pub system: Vec<Mount>,
    /// A directory for their logs alone, removed with them.
    pub logs: PathBuf,
}

#[derive(Default)]
struct Progress {
    /// The pod runs, so a container can join it.
    pod: bool,
    /// The pod's cgroup, below which everything of the services belongs.
    cgroup: Option<PathBuf>,
    _relief: Option<Relief>,
    pulling: usize,
    /// What the job waits for: every service, and that the pod is held to its limits.
    starting: usize,
    failed: Option<Failed>,
}

/// Why the services cannot be used.
#[derive(Clone, Debug)]
pub struct Failed {
    pub class: FailureClass,
    pub why: String,
}

type Served<T> = std::result::Result<T, Failed>;

impl Failed {
    /// What the declared image, command, variables or health check brought about: the job failed, not the machine.
    fn declared(why: String) -> Failed {
        Failed {
            class: FailureClass::CommandFailed,
            why,
        }
    }
}

impl From<Error> for Failed {
    fn from(error: Error) -> Failed {
        let why = match &error {
            Error::Preparation(why) | Error::Runtime(why) => why.clone(),
            error => error.to_string(),
        };
        Failed {
            class: FailureClass::Preparation,
            why,
        }
    }
}

impl From<std::io::Error> for Failed {
    fn from(error: std::io::Error) -> Failed {
        Error::from(error).into()
    }
}

struct Shared {
    setting: Setting,
    pod: String,
    /// The services', in the order they are declared.
    containers: Vec<String>,
    state: Mutex<Progress>,
    changed: Condvar,
    /// What is measured against the job's disk: the files of every service, and the job's own once it runs.
    storage: Roots,
    /// Ends what is still being pulled or started.
    stop: Cancel,
    /// The containers whose start failed or was cut off, which can have left a process.
    unfinished: Mutex<Vec<String>>,
}

pub struct Services {
    shared: Arc<Shared>,
    wanted: Vec<Wanted>,
    threads: Vec<JoinHandle<()>>,
    guard: Guard,
    removed: bool,
}

/// How long a service lasts whose worker does not come back to remove it: past everything the job may still do. Its
/// time starts before the job's, whose `timeout_secs` count from the first step.
fn lifetime_secs(timeout_secs: u64) -> u64 {
    PREPARATION_SECS + timeout_secs + AFTER_FAILURE_SECS + MAX_FINALIZE_SECS
}

/// The `/etc/hosts` of a job with these services, written beside its workspace.
pub fn hosts_mount(workspace: &Path, wanted: &[Wanted]) -> Result<Mount> {
    use std::{fmt::Write, os::unix::fs::PermissionsExt};
    let dir = crate::workspace::overlays_beside(workspace);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("hosts");
    let mut text = sentinel_protocol::agent::HOSTS.to_owned();
    for service in wanted {
        let _ = writeln!(text, "127.0.0.1\t{}", service.name);
    }
    std::fs::write(&path, text)?;
    // Whatever user an image has must read it.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    Ok(Mount {
        host: path,
        container: "/etc/hosts".into(),
        read_only: true,
        overlay: None,
    })
}

/// The variables of a service in a file for Podman, whose arguments every account of the machine can read.
fn env_file(path: &Path, env: &[(String, String)]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut text = String::new();
    for (key, value) in env {
        text.extend([key, "=", value, "\n"]);
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())?;
    Ok(())
}

/// The health check in a loop, in a file: Podman's arguments are for every account of the machine to read.
fn ready_script(path: &Path, check: &str) -> Result<Mount> {
    use std::os::unix::fs::PermissionsExt;
    let check = check.replace('\'', r"'\''");
    std::fs::write(path, format!("check='{check}'\n{UNTIL_READY}\n"))?;
    // Whatever user an image has must read it.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    Ok(Mount {
        host: path.to_owned(),
        container: READY_MOUNT.into(),
        read_only: true,
        overlay: None,
    })
}

impl Services {
    /// Starts the services and returns at once.
    pub fn start(setting: Setting, wanted: Vec<Wanted>) -> Result<Services> {
        let shared = Arc::new(Shared {
            pod: podman::pod_name(setting.attempt),
            containers: (0..wanted.len())
                .map(|index| podman::service_name(setting.attempt, index))
                .collect(),
            setting,
            state: Mutex::new(Progress {
                pulling: wanted.len(),
                starting: wanted.len() + 1,
                ..Progress::default()
            }),
            changed: Condvar::new(),
            storage: Roots::default(),
            stop: Arc::new(AtomicBool::new(false)),
            unfinished: Mutex::default(),
        });
        let (limit, attempt) = (shared.setting.limits.disk_bytes, shared.setting.attempt);
        let guard = Guard::watch(Arc::clone(&shared.storage), limit, {
            let shared = Arc::clone(&shared);
            move || {
                // Said before they end: whoever waits is told why, and not only that they did.
                shared.fail(Failed::declared(format!(
                    "the services wrote more than the job's disk limit, the {limit} bytes declared as resources.disk"
                )));
                // The one that holds the network stays, so that a job still being prepared can join it and be told.
                let mut containers = shared.containers.clone();
                containers.push(format!("sentinel-{attempt}"));
                podman::stop_named(&containers, &shared.setting.store).is_ok()
            }
        });
        let mut services = Services {
            shared: Arc::clone(&shared),
            guard,
            threads: Vec::with_capacity(wanted.len() + 1),
            wanted,
            removed: false,
        };
        services
            .threads
            .push(shared.spawn("services".into(), |shared| {
                shared.start_pod()?;
                shared.update(|state| state.starting -= 1);
                Ok(())
            })?);
        for (index, service) in services.wanted.iter().cloned().enumerate() {
            services.threads.push(
                shared.spawn(format!("service {}", service.name), move |shared| {
                    shared.run(index, &service)
                })?,
            );
        }
        Ok(services)
    }

    /// The pod the job's container has to join, once it runs.
    pub fn pod(&self, cancel: &AtomicBool) -> Result<&str> {
        let waited = self.shared.wait(cancel, |state| state.pod);
        waited.map_err(|failed| Error::Preparation(failed.why))?;
        Ok(&self.shared.pod)
    }

    /// Waits until no image is being pulled, so that the registry credential can go.
    pub fn pulled(&self, cancel: &AtomicBool) -> Result<()> {
        let waited = self.shared.wait(cancel, |state| state.pulling == 0);
        waited.map_err(|failed| Error::Preparation(failed.why))
    }

    /// Waits until every service answered its health check.
    pub fn ready(&self, cancel: &AtomicBool) -> Served<()> {
        self.shared.wait(cancel, |state| state.starting == 0)
    }

    /// Measures `paths` together with what the services write from now on. Past the limit all of them end, the
    /// job's container too.
    pub fn guard_with(&self, paths: Vec<PathBuf>) -> &Guard {
        let storage = &self.shared.storage;
        storage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(paths);
        &self.guard
    }

    /// What became of each service, by its name.
    pub fn states(&self) -> Vec<(&str, State)> {
        let states = self.shared.inspect(&self.shared.containers);
        let names = self.wanted.iter().map(|service| service.name.as_str());
        names.zip(states).collect()
    }

    /// The end of the log of each service that is `shown`, for the job's.
    pub fn logs(
        &self,
        states: &[(&str, State)],
        shown: impl Fn(&State) -> bool,
        mut write: impl FnMut(&[u8]),
    ) {
        for (index, (name, state)) in states.iter().enumerate() {
            if !shown(state) {
                continue;
            }
            let container = &self.shared.containers[index];
            write(format!("{SERVICE_LOG}{name}: {state}\n").as_bytes());
            let mut cmd = podman::podman_in(&self.shared.setting.store);
            cmd.args(["logs", "--tail", LOG_LINES, "--", container]);
            let deadline = Instant::now() + CONTAINER_START_TIMEOUT;
            if let Ok(read) = process::run(cmd, deadline, "podman logs")
                && read.success()
            {
                for lines in [&read.stdout, &read.stderr] {
                    let lines = whole_lines(lines);
                    if let Some(last) = lines.last() {
                        write(lines);
                        if *last != b'\n' {
                            write(b"\n");
                        }
                    }
                }
            }
        }
    }

    /// Ends the services and keeps the pod.
    pub fn halt(&self) -> Result<()> {
        podman::stop_named(&self.shared.containers, &self.shared.setting.store)
    }

    /// Removes the pod and everything in it, the job's container too.
    pub fn destroy(mut self) -> Result<()> {
        self.remove()
    }

    /// Can be called again after an error.
    pub(crate) fn remove(&mut self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        self.shared.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        let setting = &self.shared.setting;
        let unfinished = self.shared.unfinished.lock();
        for name in unfinished.unwrap_or_else(PoisonError::into_inner).iter() {
            podman::end_unfinished(name, &setting.store)?;
        }
        podman::remove_pod(&self.shared.pod, &setting.store)?;
        let _ = std::fs::remove_dir_all(&setting.logs);
        self.removed = true;
        Ok(())
    }
}

impl Drop for Services {
    /// A preparation that failed, or a panic: whatever cannot be removed here is found by the next recovery.
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

impl Shared {
    /// Does `work` on a thread of its own; how it fails is what everybody who waits is told.
    fn spawn(
        self: &Arc<Self>,
        name: String,
        work: impl FnOnce(&Shared) -> Served<()> + Send + 'static,
    ) -> Result<JoinHandle<()>> {
        let shared = Arc::clone(self);
        let thread = std::thread::Builder::new()
            .name("sentinel-service".into())
            .spawn(move || {
                let ended =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&shared)));
                let failed = match ended {
                    Ok(Ok(())) => return,
                    Ok(Err(failed)) => failed,
                    Err(_) => Error::Runtime("its thread panicked".into()).into(),
                };
                shared.fail(Failed {
                    why: format!("{name}: {}", failed.why),
                    ..failed
                });
            })?;
        Ok(thread)
    }

    /// The first reason is the one that is told.
    fn fail(&self, failed: Failed) {
        self.update(|state| {
            state.failed.get_or_insert(failed);
        });
    }

    fn state(&self) -> MutexGuard<'_, Progress> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update(&self, change: impl FnOnce(&mut Progress)) {
        change(&mut self.state());
        self.changed.notify_all();
    }

    /// What was reached counts although something failed since: the job is prepared to its end, so that the
    /// verdict comes with the logs.
    fn wait(&self, cancel: &AtomicBool, reached: impl Fn(&Progress) -> bool) -> Served<()> {
        let mut state = self.state();
        loop {
            if reached(&state) {
                return Ok(());
            }
            if let Some(failed) = &state.failed {
                return Err(failed.clone());
            }
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Preparation("canceled".into()).into());
            }
            state = self
                .changed
                .wait_timeout(state, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn podman(
        &self,
        args: impl FnOnce(&mut std::process::Command),
        what: &'static str,
    ) -> Served<process::Output> {
        let mut cmd = podman::podman_in(&self.setting.store);
        args(&mut cmd);
        let _turn = podman::turn(&self.setting.store, &self.stop, &|| {})?;
        let output = process::run_canceled(
            cmd,
            Instant::now() + CONTAINER_START_TIMEOUT,
            what,
            Some(&self.stop),
        )?;
        if output.success() {
            return Ok(output);
        }
        let class = if cannot_execute(&String::from_utf8_lossy(&output.stderr)) {
            FailureClass::CommandFailed
        } else {
            FailureClass::Preparation
        };
        Err(Failed {
            class,
            why: format!("{what}: {}", output.stderr_excerpt()),
        })
    }

    fn is_unfinished(&self, container: &str) {
        let mut unfinished = self
            .unfinished
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        unfinished.push(container.to_owned());
    }

    /// Why a start failed: only the command of a service whose container had its image can be missing there.
    fn not_started(&self, container: &str, failed: Failed) -> Failed {
        if failed.class != FailureClass::CommandFailed {
            return failed;
        }
        match podman::writable_layer(container, &self.setting.store) {
            Ok(layer) if podman::ran_without_image(&layer) => Error::Preparation(
                "the container started without its image: something calls Podman as the worker's account and not \
                 through `sentinel-worker podman`"
                    .into(),
            )
            .into(),
            Ok(_) => Failed::declared(
                "its command is not in the image, or cannot be executed there".into(),
            ),
            Err(error) => error.into(),
        }
    }

    fn start_pod(&self) -> Served<()> {
        let setting = &self.setting;
        let parent = cgroup_parent()?;
        let path = with_pause_program(&setting.hosts.host.with_file_name("pause"))?;
        let new = podman::note_first_pod(&setting.store)?;
        let created = self.podman(
            |cmd| {
                cmd.env("PATH", &path)
                    .args(["pod", "create", "--name", &self.pod])
                    .args(["--infra-name", &podman::infra_name(setting.attempt)])
                    .args(podman::labels(setting.worker, setting.attempt))
                    .args(["--share", "net"])
                    .args(setting.network.arguments())
                    // Nothing of it outlives its containers, which end by themselves should the worker never return.
                    .args(["--exit-policy", "stop"])
                    .args(setting.limits.cgroup_arguments());
                if let Some(parent) = parent {
                    cmd.arg("--cgroup-parent").arg(parent);
                }
            },
            "podman pod create",
        );
        if new.is_some() && created.is_err() {
            podman::next_pod_is_first(&setting.store);
        }
        drop(new);
        let created = created?;
        let id = String::from_utf8_lossy(created.stdout.trim_ascii()).into_owned();
        self.podman(
            |cmd| {
                // Podman 6 looks for the first process only now.
                cmd.env("PATH", path)
                    .args(["pod", "start", "--", &self.pod]);
            },
            "podman pod start",
        )
        .inspect_err(|_| self.is_unfinished(&podman::infra_name(setting.attempt)))?;
        // Only what needs the rules waits for them: without a network the others go on while Podman answers.
        let confined = setting.network.is_egress();
        if !confined {
            self.update(|state| state.pod = true);
        }
        let (pid, infra) =
            podman::inspect_named(&podman::infra_name(setting.attempt), &setting.store)?;
        if confined {
            setting.network.confine(pid, Some(&self.stop))?;
            self.update(|state| state.pod = true);
        }
        let cgroup = infra.as_deref().and_then(|path| pod_cgroup(path, &id));
        let cgroup = cgroup.ok_or_else(|| {
            Error::Runtime(
                "the services' cgroup is not visible, so they cannot be held to the job's limits"
                    .into(),
            )
        })?;
        self.update(|state| state.cgroup = Some(cgroup.to_owned()));
        hold(cgroup, &setting.limits)?;
        let relief =
            Relief::start(cgroup, setting.limits.memory_bytes).map_err(crate::Error::from)?;
        self.update(|state| state._relief = Some(relief));
        Ok(())
    }

    fn run(&self, index: usize, service: &Wanted) -> Served<()> {
        let setting = &self.setting;
        let _named = setting.images.name(&[&service.image]);
        setting.images.pull_for_tenant(
            &service.image,
            setting.tenant,
            setting.credential,
            &setting.authfile,
            &setting.store,
            podman::IMAGE_PULL_TIMEOUT,
            &self.stop,
        )?;
        self.update(|state| state.pulling -= 1);
        self.wait(&self.stop, |state| state.pod)?;
        let name = &self.containers[index];
        let env = setting
            .hosts
            .host
            .with_file_name(format!("service{index}.env"));
        env_file(&env, &service.env)?;
        let monitor = env.with_extension("pid");
        let script = match &service.ready {
            Some(check) => Some(ready_script(&env.with_extension("ready"), check)?),
            None => None,
        };
        self.podman(
            |cmd| {
                cmd.args(["create", "--name", name, "--pod", &self.pod])
                    .args(podman::labels(setting.worker, setting.attempt))
                    .args(setting.limits.cgroup_arguments())
                    .arg("--pids-limit")
                    .arg(setting.limits.pids.to_string())
                    .args(["--hostname", HOST_NAME, "--no-hosts"])
                    .arg("--env-file")
                    .arg(&env)
                    .args(["--image-volume", "tmpfs"])
                    .args(["--tmpfs", podman::SECRETS_TMPFS])
                    .args(["--cap-drop", "ALL"])
                    // What an entry point needs to hand its data directory to the server's user and become that user.
                    // SETPCAP lets it give up capabilities for good, as that of Redis does; it gains none by it.
                    .args([
                        "--cap-add",
                        "CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETPCAP,SETUID",
                    ])
                    .args(["--security-opt", "no-new-privileges"])
                    .args(crate::selinux::container_arguments(&setting.tenant))
                    // Podman would run the image's own check outside the job's limits, as often as the image says, and give
                    // an image that starts an init the cgroups to write to.
                    .args(["--no-healthcheck", "--systemd=false"])
                    .args(["--ulimit", "core=0:0"])
                    .args(setting.limits.file_size_argument())
                    .args(["--log-driver", "k8s-file", "--log-opt", LOG_BYTES])
                    .arg("--log-opt")
                    .arg(format!(
                        "path={}",
                        setting.logs.join(index.to_string()).display()
                    ))
                    .arg("--conmon-pidfile")
                    .arg(&monitor)
                    .arg("--timeout")
                    .arg(lifetime_secs(setting.limits.lifetime_secs).to_string())
                    .args(["--pull", "never"])
                    .arg("--volume")
                    .arg(setting.hosts.volume());
                for mount in &setting.system {
                    cmd.arg("--volume").arg(mount.volume());
                }
                if let Some(script) = &script {
                    cmd.arg("--volume").arg(script.volume());
                }
                // Its processes show their arguments to the whole machine anyway.
                cmd.arg("--")
                    .arg(&*setting.store.image(&service.image))
                    .args(&service.command);
            },
            "podman create",
        )?;
        std::fs::remove_file(&env)?;
        // Nothing starts to write any more once the others wrote too much.
        if let Some(failed) = &self.state().failed {
            return Err(failed.clone());
        }
        self.podman(
            |cmd| {
                // With it Podman leaves the monitor in the worker's own cgroup (`moveConmonToCgroupAndSignal`).
                cmd.args(["start", "--", name]).env_remove("INVOCATION_ID");
            },
            "podman start",
        )
        .inspect_err(|_| self.is_unfinished(name))
        .map_err(|failed| self.not_started(name, failed))?;
        let layer = podman::writable_layer(name, &setting.store)?;
        let mut storage = self.storage.lock().unwrap_or_else(PoisonError::into_inner);
        storage.push(layer);
        drop(storage);
        self.wait(&self.stop, |state| state.cgroup.is_some())?;
        let cgroup = self.state().cgroup.clone().unwrap_or_default();
        confine_monitor(&monitor, &cgroup)?;
        match service.ready {
            Some(_) => self.await_ready(name, service.timeout)?,
            None => self.update(|state| state.starting -= 1),
        }
        Ok(())
    }

    /// Counts the service as started once its check succeeded. `timeout` is for the check alone: what Podman needs to
    /// begin it is not the service's time, and nobody waits for what Podman does after it.
    fn await_ready(&self, container: &str, timeout: Duration) -> Served<()> {
        let mut cmd = podman::podman_in(&self.setting.store);
        cmd.args(["exec", "--", container, "/bin/sh", READY_MOUNT]);
        let began = Arc::new(OnceLock::new());
        let ready = Arc::new(AtomicBool::new(false));
        let hear = {
            let (began, ready) = (Arc::clone(&began), Arc::clone(&ready));
            move |said: &[u8]| {
                began.get_or_init(Instant::now);
                if said.contains(&READY) {
                    ready.store(true, Ordering::Release);
                }
            }
        };
        let mut told = false;
        let mut tell = || {
            if !std::mem::replace(&mut told, true) {
                self.update(|state| state.starting -= 1);
            }
        };
        let asked = Instant::now();
        let answer = process::run_heard(
            cmd,
            asked + CONTAINER_START_TIMEOUT + timeout + CONTAINER_START_TIMEOUT,
            "podman exec",
            Some(&self.stop),
            hear,
            |_| {
                if ready.load(Ordering::Acquire) {
                    tell();
                    return true;
                }
                match began.get() {
                    Some(began) => began.elapsed() < timeout,
                    None => asked.elapsed() < CONTAINER_START_TIMEOUT,
                }
            },
        );
        if ready.load(Ordering::Acquire) {
            tell();
            return Ok(());
        }
        match answer {
            Err(Error::Timeout(_)) if began.get().is_some() => Err(Failed::declared(format!(
                "not ready within {} s",
                timeout.as_secs()
            ))),
            Err(error) => Err(error.into()),
            // The check only ends by itself when it succeeds: the container ended, it has no shell, or Podman failed.
            Ok(output) => {
                let state = &self.inspect(&[container.to_owned()])[0];
                let said = output.stderr_excerpt();
                Err(match (state, output.code) {
                    (State::Ended { out_of_memory, .. }, _) => Failed {
                        class: if *out_of_memory {
                            FailureClass::OutOfMemory
                        } else {
                            FailureClass::CommandFailed
                        },
                        why: format!("{state} before it was ready"),
                    },
                    _ if cannot_execute(&String::from_utf8_lossy(&output.stderr)) => {
                        Failed::declared(format!("its health check cannot run: {said}"))
                    }
                    (State::Other(status), Some(code))
                        if status == "running"
                            && began.get().is_some()
                            && !PODMAN_FAILED.contains(&code) =>
                    {
                        Failed::declared(format!(
                            "its health check ended with {code} before it succeeded: {said}"
                        ))
                    }
                    _ => {
                        Error::Runtime(format!("podman exec: {said} (the service: {state})")).into()
                    }
                })
            }
        }
    }

    /// What became of these containers, in one call.
    fn inspect(&self, containers: &[String]) -> Vec<State> {
        let mut cmd = podman::podman_in(&self.setting.store);
        cmd.args([
            "inspect",
            "--format",
            "{{.Name}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
            "--",
        ])
        .args(containers);
        let deadline = Instant::now() + CONTAINER_START_TIMEOUT;
        // It fails when one of them does not exist, and still answers for the others.
        let output = match process::run(cmd, deadline, "podman inspect") {
            Ok(output) => output,
            Err(error) => {
                let unknown = format!("in an unknown state ({error})");
                return vec![State::Other(unknown); containers.len()];
            }
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let state = |container: &String| {
            text.lines()
                .find_map(|line| line.strip_prefix(container.as_str())?.strip_prefix(' '))
                .map_or_else(|| State::Other("never started".into()), State::parse)
        };
        containers.iter().map(state).collect()
    }
}

/// Whether the OCI runtime says that the image has no such command, or nothing that can be executed. Podman's own words and
/// exit codes for that (`ErrOCIRuntimeNotFound`, `ErrOCIRuntimePermissionDenied`, 126, 127) do not tell: it gives them to
/// every message with "no such file or directory", "permission denied" or "operation not permitted" in it, whether that is
/// about the command, a cgroup, a mount or a limit of the machine.
fn cannot_execute(said: &str) -> bool {
    // runc: Go's `exec.Error`.
    let runc = said.split_once(": exec: \"").is_some_and(|(_, said)| {
        [
            "executable file not found",
            "no such file or directory",
            "permission denied",
            "is a directory",
        ]
        .iter()
        .any(|why| said.contains(why))
    });
    // crun: `find_executable`, and before version 1.15 or so its callers.
    let crun = [
        ("executable file `", "` not found"),
        ("the path `", "` exists but it is not executable"),
        ("the path `", "` is not a regular file"),
        ("open executable", ": Permission denied"),
    ]
    .iter()
    .any(|(start, end)| {
        said.split_once(start)
            .is_some_and(|(_, said)| said.contains(end))
    });
    runc || crun
}

/// Without the first line when its start is missing: a secret cut in two there would not be recognized in the job's log.
fn whole_lines(output: &[u8]) -> &[u8] {
    if output.len() < process::OUTPUT_TAIL_BYTES {
        return output;
    }
    output
        .split_once(|byte| *byte == b'\n')
        .map_or(&[], |(_, rest)| rest)
}

/// What became of a service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Ended { code: String, out_of_memory: bool },
    Other(String),
}

impl State {
    /// From Podman's status, exit code and whether the kernel killed it for memory.
    fn parse(text: &str) -> State {
        let mut fields = text.split_whitespace();
        let mut next = || fields.next().unwrap_or_default().to_owned();
        let (status, code, oom) = (next(), next(), next());
        match status.as_str() {
            "exited" | "stopped" => State::Ended {
                code,
                out_of_memory: oom == "true",
            },
            _ => State::Other(status),
        }
    }

    pub fn ended(&self) -> bool {
        matches!(self, State::Ended { .. })
    }
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            State::Ended {
                out_of_memory: true,
                ..
            } => f.write_str("ended for want of memory"),
            State::Ended { code, .. } => write!(f, "ended with {code}"),
            State::Other(state) => f.write_str(state),
        }
    }
}

/// The cgroup of the pod `id`, above one of its containers.
fn pod_cgroup<'a>(container: &'a Path, id: &str) -> Option<&'a Path> {
    container.ancestors().skip(1).find(|dir| {
        !id.is_empty()
            && dir
                .file_name()
                .is_some_and(|name| name.to_string_lossy().contains(id))
    })
}

/// Holds everything below `cgroup` to the job's limits. Podman passes them to systemd, but with its cgroupfs manager
/// it leaves a rootless pod without any, so they are read back and written here.
fn hold(cgroup: &Path, limits: &Limits) -> Result<()> {
    let max = memory::most(limits.memory_bytes);
    let cpu = format!("{} 100000", u64::from(limits.cpu_millis) * 100);
    let wanted = [
        ("memory.max", max.to_string()),
        ("memory.high", limits.memory_bytes.to_string()),
        ("memory.swap.max", "0".to_owned()),
        ("cpu.max", cpu.clone()),
        ("pids.max", limits.pids.to_string()),
    ];
    let read = |file: &str| std::fs::read_to_string(cgroup.join(file)).unwrap_or_default();
    for (file, value) in &wanted {
        if read(file).trim() != value {
            let _ = std::fs::write(cgroup.join(file), value);
        }
    }
    // The kernel rounds the memory limit down to whole pages.
    let memory = read("memory.max").trim().parse::<u64>();
    let high = read("memory.high").trim().parse::<u64>();
    if memory.is_ok_and(|bytes| bytes <= max)
        && high.is_ok_and(|bytes| bytes <= limits.memory_bytes)
        && read("cpu.max").trim() == cpu
    {
        return Ok(());
    }
    Err(Error::Runtime(
        "the services cannot be held to the job's limits: this account's cgroup has no memory or cpu controller".into(),
    ))
}

/// Puts Podman's monitor of a service below the job's limits: it works as hard as the service writes its log. Podman's
/// systemd manager has done so already; on cgroups of version 2 its cgroupfs manager makes the directory and leaves the
/// process where it was (`AddPid` in containers/common).
fn confine_monitor(pidfile: &Path, pod: &Path) -> Result<()> {
    let pid = std::fs::read_to_string(pidfile)?;
    let pid = pid.trim();
    let Ok(now) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        // The service has ended, and its monitor with it.
        return Ok(());
    };
    let pod_name = pod.file_name().unwrap_or_default().to_string_lossy();
    if now.trim().split('/').any(|part| part == pod_name) {
        return Ok(());
    }
    let dir = pod.join("conmon");
    std::fs::create_dir_all(&dir)?;
    match std::fs::write(dir.join("cgroup.procs"), pid) {
        Err(error) if error.raw_os_error() != Some(libc::ESRCH) => Err(Error::Runtime(format!(
            "the log of the services cannot be held to the job's limits: {error}"
        ))),
        _ => Ok(()),
    }
}

/// A `PATH` for Podman that has a program for the first process of a pod in `dir`, a new directory of the attempt. Podman takes
/// `catatonit` from its own directories or from there, and distributions let it be installed without. Ours comes last.
fn with_pause_program(dir: &Path) -> Result<OsString> {
    std::fs::create_dir(dir)?;
    std::os::unix::fs::symlink(step_agent::program(), dir.join("catatonit"))?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs = std::env::split_paths(&path).chain([dir.to_owned()]);
    std::env::join_paths(dirs).map_err(|e| Error::Runtime(format!("PATH: {e}")))
}

/// Where a pod's cgroup goes when Podman manages cgroups itself: beside the worker's own, where the containers of
/// other jobs are. Without a parent it would give a rootless pod no cgroup at all.
fn cgroup_parent() -> Result<Option<&'static str>> {
    static PARENT: OnceLock<Option<String>> = OnceLock::new();
    if let Some(parent) = PARENT.get() {
        return Ok(parent.as_deref());
    }
    let parent = if podman::probe()?.cgroup_manager == "cgroupfs" {
        let own = std::fs::read_to_string("/proc/self/cgroup")?;
        let own = own.lines().find_map(|line| line.strip_prefix("0::"));
        own.and_then(|own| Path::new(own.trim()).parent())
            .map(|parent| parent.to_string_lossy().into_owned())
    } else {
        None
    };
    Ok(PARENT.get_or_init(|| parent).as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pods_cgroup_is_found_under_either_cgroup_manager() {
        let id = "ca6419b25b654508cba988e76a9f273f0124f935f8ed167f25d5fda0de62bd7c";
        let cgroupfs = format!("/sys/fs/cgroup/system.slice/w.service/{id}/libpod-2fb5");
        assert_eq!(
            pod_cgroup(Path::new(&cgroupfs), id).unwrap(),
            Path::new("/sys/fs/cgroup/system.slice/w.service").join(id)
        );
        let slice = format!("/sys/fs/cgroup/user.slice/user-libpod_pod_{id}.slice");
        let systemd = format!("{slice}/libpod-2fb5.scope/container");
        assert_eq!(
            pod_cgroup(Path::new(&systemd), id).unwrap(),
            Path::new(&slice)
        );
        assert_eq!(
            pod_cgroup(Path::new("/sys/fs/cgroup/system.slice/w.service/2fb5"), id),
            None
        );
    }

    #[test]
    fn podman_finds_a_program_that_holds_a_pod_after_all_of_the_machines() {
        let dir = tempfile::tempdir().unwrap();
        let ours = dir.path().join("pause");
        let path = with_pause_program(&ours).unwrap();
        let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
        assert_eq!(dirs.pop().as_ref(), Some(&ours));
        assert_eq!(
            dirs,
            std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>()
        );
        assert_eq!(
            std::fs::read_link(ours.join("catatonit")).unwrap(),
            step_agent::program()
        );
    }

    /// Recorded from Podman 5.7 with runc 1.5.1 and crun 1.24, but for the last command, which is from the source of crun
    /// 1.14. Podman ends most of the others in the words for a missing command too.
    #[test]
    fn only_what_the_runtime_says_of_the_command_blames_the_command() {
        let runc = "Error: unable to start container \"ID\": runc: runc create failed: unable to start container process: error during container init: ";
        let crun = "Error: unable to start container \"ID\": crun: ";
        let absent = ": OCI runtime attempted to invoke a command that was not found";
        let denied = ": OCI permission denied";
        for (runtime, said, end) in [
            (
                runc,
                r#"exec: "/nowhere": stat /nowhere: no such file or directory"#,
                absent,
            ),
            (
                runc,
                r#"exec: "nowhere": executable file not found in $PATH"#,
                absent,
            ),
            (runc, r#"exec: "/x": permission denied"#, denied),
            (runc, r#"exec: "/etc": is a directory"#, ""),
            (
                crun,
                "executable file `/nowhere` not found: No such file or directory",
                absent,
            ),
            (
                crun,
                "executable file `nowhere` not found in $PATH: No such file or directory",
                absent,
            ),
            (
                crun,
                "the path `/x` exists but it is not executable: Operation not permitted",
                denied,
            ),
            (
                crun,
                "the path `/etc` is not a regular file: Operation not permitted",
                denied,
            ),
            (crun, "open executable: Permission denied", denied),
        ] {
            assert!(cannot_execute(&format!("{runtime}{said}{end}")), "{said}");
        }
        for (runtime, said, end) in [
            (
                runc,
                "failed to fulfil mount request: open /w/src: no such file or directory",
                absent,
            ),
            (
                runc,
                "error setting cgroup config for procHooks process: unable to set unified resource \"memory.nope\": openat2 /sys/fs/cgroup/c.scope/memory.nope: no such file or directory",
                absent,
            ),
            (
                runc,
                "error setting rlimits for ready process: error setting rlimit type 7: operation not permitted",
                denied,
            ),
            (
                crun,
                "cannot stat `/w/src`: No such file or directory",
                absent,
            ),
            (
                crun,
                "open `memory.nope`: No such file or directory",
                absent,
            ),
            (
                crun,
                "setrlimit `RLIMIT_NOFILE`: Operation not permitted",
                denied,
            ),
            ("", "Error: beginning transaction: database is locked", ""),
            (
                "",
                "Error: unable to start container \"ID\": mounting storage for container ID: write /r/overlay-layers/.tmp-mountpoints.json1: no space left on device",
                "",
            ),
            (
                "",
                "Error: saving container ID state: writing container ID state: database or disk is full",
                "",
            ),
            (
                "",
                "Error: OCI runtime error: unable to start container \"ID\": runc: runc create failed: container with given ID already exists",
                "",
            ),
        ] {
            assert!(!cannot_execute(&format!("{runtime}{said}{end}")), "{said}");
        }
    }

    #[test]
    fn a_log_whose_start_was_cut_away_begins_with_a_whole_line() {
        assert_eq!(whole_lines(b"all of it"), b"all of it");
        let mut long = vec![b'x'; process::OUTPUT_TAIL_BYTES - 6];
        long[2] = b'\n';
        long.extend_from_slice(b"\nlast\n");
        assert_eq!(long.len(), process::OUTPUT_TAIL_BYTES);
        assert_eq!(whole_lines(&long), &long[3..]);
        assert_eq!(whole_lines(&vec![b'x'; process::OUTPUT_TAIL_BYTES]), b"");
    }

    #[test]
    fn a_service_outlasts_everything_its_job_may_still_run() {
        let job = 6 * 60 * 60;
        // The first step waits for the images too, and what runs after a failure has time beyond the job's own.
        let preparation = podman::IMAGE_PULL_TIMEOUT.as_secs();
        assert!(lifetime_secs(job) > preparation + job + AFTER_FAILURE_SECS + MAX_FINALIZE_SECS);
    }

    #[test]
    fn a_pod_is_held_to_the_limits_podman_left_out_and_refused_without_controllers() {
        let limits = Limits {
            cpu_millis: 1_500,
            memory_bytes: 256 << 20,
            pids: 64,
            disk_bytes: 0,
            lifetime_secs: 60,
        };
        let dir = tempfile::tempdir().unwrap();
        for (file, value) in [
            ("memory.max", "max\n"),
            ("memory.high", "max\n"),
            ("memory.swap.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("pids.max", "max\n"),
        ] {
            std::fs::write(dir.path().join(file), value).unwrap();
        }
        hold(dir.path(), &limits).unwrap();
        let read = |file: &str| std::fs::read_to_string(dir.path().join(file)).unwrap();
        let max = memory::most(limits.memory_bytes);
        assert_eq!(read("memory.max"), max.to_string());
        assert_eq!(read("memory.high"), limits.memory_bytes.to_string());
        assert_eq!(read("memory.swap.max"), "0");
        assert_eq!(read("cpu.max"), "150000 100000");
        assert_eq!(read("pids.max"), "64");
        assert!(hold(&dir.path().join("none"), &limits).is_err());
    }
}
