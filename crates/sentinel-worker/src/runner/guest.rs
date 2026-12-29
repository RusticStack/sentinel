//! A runner in a microVM: one Firecracker guest per lease, booted from the
//! runner guest image, with the listener started by the image's own entry point.
//!
//! The guest is the generic job VM of [`crate::microvm`], so its isolation, its egress policy, its
//! snapshot warm start and its reconciliation after a worker restart are the ones a pipeline job gets.
//! It has the Docker engine of a job with `docker: true`, for `container:`, services and Docker actions.
//! What is the runner's own:
//!
//! - the VM is named for the lease (a lease id read as an attempt id: both are 16 random bytes, and a
//!   VM directory is all that either names here), so startup reconciliation removes a runner guest a
//!   dead worker left exactly as it removes a job's;
//! - the just-in-time configuration goes into the guest's in-memory secret directory, from memory, and
//!   is removed from it when the listener ends. It is never an argument, an environment value or a
//!   host file.
//!
//! Only Linux guests exist.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use sentinel_core::{AttemptId, RunnerLeaseId, WorkerId};
use sentinel_pipeline::run::StepCommand;

use super::{Exit, Image, MAX_CONFIG_BYTES, dir_of, hex16, work_dir};
use crate::{
    Error, Result,
    microvm::{self, StartReport, Vm},
    podman::{Limits, Network, Store},
    workspace,
};

/// The guest image's entry point, started as the image's user (root) with no input: it reads the
/// configuration from [`ENV_CONFIG`] and runs the listener as the `runner` user. The image's contract (`examples/Containerfile.runner-guest`).
pub const START: &str = "/usr/local/bin/sentinel-runner-guest";

/// The name of the configuration inside the guest's secret directory.
pub const CONFIG_FILE: &str = "jitconfig";

/// Tells the entry point where the configuration is: a path, never the value.
pub const ENV_CONFIG: &str = "SENTINEL_RUNNER_CONFIG";
/// How long the listener has to stop on a cancel before the guest's processes are killed.
const STOP_GRACE: Duration = Duration::from_secs(10);
/// How often a running guest's cancel flag is looked at.
const CANCEL_POLL: Duration = Duration::from_millis(200);

/// One runner guest as it is started and then torn down. Data until [`Plan::start`]: a plan that is
/// never started made nothing.
#[derive(Debug)]
pub struct Plan {
    name: String,
    root: PathBuf,
    dir: PathBuf,
    setup: Arc<microvm::Setup>,
    worker: WorkerId,
    attempt: AttemptId,
    image: Image,
    limits: Limits,
    network: Network,
}

impl Plan {
    pub fn new(
        root: &Path,
        setup: Arc<microvm::Setup>,
        worker: WorkerId,
        lease: RunnerLeaseId,
        image: &Image,
        limits: Limits,
        network: Network,
    ) -> Result<Plan> {
        let attempt = AttemptId::from_bytes(*lease.as_bytes())
            .map_err(|_| Error::Preparation("runner lease".into()))?;
        Ok(Plan {
            name: format!("sentinel-runner-vm-{}", hex16(lease)),
            root: root.to_path_buf(),
            dir: dir_of(root, lease),
            setup,
            worker,
            attempt,
            image: image.clone(),
            limits,
            network,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What the entry point is started with: where the configuration is.
    pub fn environment(&self) -> Vec<(String, String)> {
        vec![(
            ENV_CONFIG.to_owned(),
            format!(
                "{}/{CONFIG_FILE}",
                sentinel_protocol::agent::SECRET_MOUNTS[0]
            ),
        )]
    }

    /// Boots the guest, hands the listener its configuration and waits for it to end. The guest is gone
    /// when this returns, whatever it returns. `started`, when the guest came up, is told how: the
    /// start mode and time a warm start is measured by.
    pub fn start(
        &self,
        config: &[u8],
        cancel: &AtomicBool,
        started: &dyn Fn(&StartReport),
    ) -> Result<Exit> {
        if config.is_empty() || config.len() > MAX_CONFIG_BYTES {
            return Err(Error::Preparation("runner configuration".into()));
        }
        let work = self.stage()?;
        let vm = Vm::start_canceled(
            &self.root,
            &self.setup,
            self.worker,
            self.attempt,
            self.image.as_str(),
            Some(microvm::ENGINE_IMAGE),
            self.limits,
            &work,
            &[],
            &Store::Shared,
            self.network,
            cancel,
        )?;
        started(vm.start_report());
        let outcome = vm
            .deliver_secret_file(CONFIG_FILE, config)
            .and_then(|()| self.listen(&vm, cancel));
        // The configuration is spent or refused by now; a guest that still answers drops its copy
        // before it is powered off, and one that does not loses it with its memory.
        let _ = vm.retract_secrets();
        let destroyed = vm.destroy();
        let exit = outcome?;
        destroyed?;
        Ok(exit)
    }

    /// Runs the entry point to its end, with a watcher that stops the guest's processes on a cancel.
    fn listen(&self, vm: &Vm, cancel: &AtomicBool) -> Result<Exit> {
        let command = StepCommand {
            script: None,
            argv: vec![START.to_owned()],
            env: self.environment(),
            values: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs: self.limits.lifetime_secs,
        };
        let done = AtomicBool::new(false);
        let exit = thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    if cancel.load(Ordering::Acquire) {
                        // A guest that does not stop in time loses its VM, which ends the exec below.
                        let _ = microvm::terminate_named(&self.root, self.attempt, STOP_GRACE);
                        return;
                    }
                    thread::park_timeout(CANCEL_POLL);
                }
            });
            let exit = vm.exec(&command, &[]);
            done.store(true, Ordering::Release);
            watcher.thread().unpark();
            exit
        });
        let canceled = cancel.load(Ordering::Acquire);
        match exit {
            Ok(exit) => Ok(Exit {
                code: if exit.timed_out { None } else { exit.code },
                canceled,
            }),
            // A cancel that had to take the VM away ends the exec with an error; it is still a cancel.
            Err(_) if canceled => Ok(Exit {
                code: None,
                canceled,
            }),
            Err(e) => Err(e),
        }
    }

    /// The lease's directory and the (empty) workspace the VM is given, both the worker account's alone.
    fn stage(&self) -> Result<PathBuf> {
        let work = work_dir(&self.dir);
        for dir in [&self.dir, &work] {
            fs::create_dir_all(dir).map_err(|e| Error::Preparation(format!("runner dir: {e}")))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::Preparation(format!("runner dir: {e}")))?;
        }
        Ok(work)
    }

    /// Removes the guest (if a start left one) and everything the lease wrote on the host.
    pub fn destroy(&self) -> Result<()> {
        if microvm::exists(&self.root, self.attempt) {
            microvm::remove_named(&self.root, self.attempt)?;
        }
        workspace::remove_tree(&self.dir)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::microvm::net;

    fn setup() -> Arc<microvm::Setup> {
        Arc::new(microvm::Setup {
            monitor: microvm::Monitor::Firecracker("/usr/local/bin/firecracker".into()),
            kernel: PathBuf::from("/var/lib/sentinel/vmlinux"),
            agent: PathBuf::from("/var/lib/sentinel/sentinel-agent"),
            snapshots: true,
            guard: net::Guard::default(),
        })
    }

    fn image() -> Image {
        Image::parse("ghcr.io/rusticstack/sentinel-runner-guest@sha256:0000000000000000000000000000000000000000000000000000000000000000").unwrap()
    }

    fn plan(lease: RunnerLeaseId) -> Plan {
        Plan::new(
            Path::new("/var/lib/sentinel-worker"),
            setup(),
            WorkerId::new(),
            lease,
            &image(),
            Limits {
                cpu_millis: 4_000,
                memory_bytes: 8 << 30,
                pids: super::super::PIDS,
                disk_bytes: 0,
                lifetime_secs: 60,
            },
            Network::Egress,
        )
        .unwrap()
    }

    #[test]
    fn a_guest_is_named_and_placed_by_its_lease_so_a_restart_finds_it() {
        let lease = RunnerLeaseId::new();
        let (a, b) = (plan(lease), plan(lease));
        assert_eq!((a.name(), a.dir()), (b.name(), b.dir()));
        assert_eq!(a.name(), format!("sentinel-runner-vm-{}", hex16(lease)));
        assert_eq!(
            a.dir(),
            dir_of(Path::new("/var/lib/sentinel-worker"), lease)
        );
        assert_ne!(a.name(), plan(RunnerLeaseId::new()).name());
    }

    #[test]
    fn the_entry_point_is_told_where_the_configuration_is_and_never_what_it_is() {
        let env = plan(RunnerLeaseId::new()).environment();
        assert_eq!(
            env,
            vec![(
                ENV_CONFIG.to_owned(),
                format!(
                    "{}/{CONFIG_FILE}",
                    sentinel_protocol::agent::SECRET_MOUNTS[0]
                ),
            )]
        );
    }

    #[test]
    fn a_configuration_the_worker_would_never_send_is_refused_before_a_guest_boots() {
        let plan = plan(RunnerLeaseId::new());
        let cancel = AtomicBool::new(false);
        let booted = std::cell::Cell::new(false);
        for config in [Vec::new(), vec![b'x'; MAX_CONFIG_BYTES + 1]] {
            assert_matches!(
                plan.start(&config, &cancel, &|_| booted.set(true)),
                Err(Error::Preparation(_))
            );
        }
        assert!(!booted.get());
        assert!(!plan.dir().exists());
    }
}
