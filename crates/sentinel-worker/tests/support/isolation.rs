//! Which isolation a worker test runs its jobs under.
//!
//! The same test runs under rootless Podman by default and under Firecracker microVMs when
//! `SENTINEL_MICROVM_TESTS` is set, with the setup in `SENTINEL_FIRECRACKER`, `SENTINEL_GUEST_KERNEL` and
//! `SENTINEL_AGENT` (a KVM host, an account that can use `/dev/kvm`). Both need Podman: the image
//! is pulled into its store, and the microVM executor builds the guest root file system from it.

#![allow(dead_code)]

#[path = "monitor.rs"]
mod monitor;

use std::{path::Path, sync::Arc};

use sentinel_core::{AttemptId, WorkerId};
use sentinel_worker::{
    attempt::Runtime,
    executor::Executor,
    host::Isolation,
    microvm::{self, Setup},
    podman::{self, Limits, Network, Store},
    sandbox::Sandbox,
};

/// Whether this run puts jobs in microVMs.
pub fn microvm() -> bool {
    std::env::var_os("SENTINEL_MICROVM_TESTS").is_some()
}

/// "container" or "microvm", for messages.
pub fn name() -> &'static str {
    if microvm() { "microvm" } else { "container" }
}

/// Fails a test started without a sandbox to run in: a rootless Podman account, or a KVM host for the microVM run.
pub fn require() {
    assert!(
        std::env::var_os("SENTINEL_PODMAN_TESTS").is_some() || microvm(),
        "set SENTINEL_PODMAN_TESTS=1 as a rootless Podman account, or SENTINEL_MICROVM_TESTS=1 on a KVM host"
    );
    assert!(
        std::env::var_os("SENTINEL_AGENT").is_some(),
        "SENTINEL_AGENT is required: the static sentinel-agent"
    );
}

fn setup() -> Option<Arc<Setup>> {
    if !microvm() {
        return None;
    }
    let path = |name: &str| {
        std::path::PathBuf::from(
            std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")),
        )
    };
    let setup = Setup {
        monitor: monitor::monitor(),
        kernel: path("SENTINEL_GUEST_KERNEL"),
        agent: path("SENTINEL_AGENT"),
        // One is made beside the job, and a test that ends before it would leave its VM.
        guest_agent: None,
        snapshots: false,
        warm_up: None,
    };
    setup.check().unwrap();
    Some(Arc::new(setup))
}

/// The worker's runtime for this run: microVMs as the default executor, or `None` for the container default.
pub fn runtime() -> Option<Runtime> {
    Some(Runtime {
        windows: None,
        default: Some(Isolation::Microvm),
        microvm: Some(setup()?),
        overlays: false,
    })
}

/// As [`runtime`], where microVMs also start from snapshots: the first of a shape cold, the later ones restored. One is made
/// beside its job, so a test calls [`settle`] after every job, or waits until no VM is left.
pub fn warm_runtime() -> Option<Runtime> {
    let mut runtime = runtime()?;
    Arc::make_mut(runtime.microvm.as_mut()?).snapshots = true;
    Some(runtime)
}

/// Waits for the snapshot that a job had made, so that the next one starts from it.
pub fn settle(worker_dir: &Path) {
    if !microvm() {
        return;
    }
    microvm::settle_templates(worker_dir);
    let made = std::fs::read_dir(worker_dir.join(microvm::DIR).join("snapshots"));
    assert!(made.unwrap().count() > 0, "the next job would start cold");
}

/// Puts an executor under this run's isolation.
pub fn apply(executor: &Executor) {
    if let Some(runtime) = runtime() {
        executor.set_runtime(runtime);
    }
}

/// Removes what an attempt that ran without an executor left. The attempt itself tries for ten seconds, which is short
/// on a busy machine, and it is the executor that goes on trying.
pub fn put_away(attempt: AttemptId, store: &Store) {
    if !microvm() {
        let name = format!("sentinel-{attempt}");
        podman::remove_named_within(&name, store, podman::PATIENT_REMOVE_TIMEOUT).unwrap();
    }
}

/// The worker's live sandboxes: its containers and its microVMs.
pub fn sandboxes(worker: WorkerId, worker_dir: &Path) -> usize {
    podman::owned(worker).unwrap().len() + microvm::owned(worker_dir).len()
}

/// Whether the attempt's sandbox still exists.
pub fn sandbox_exists(worker: WorkerId, worker_dir: &Path, attempt: AttemptId) -> bool {
    if microvm() {
        return microvm::exists(worker_dir, attempt);
    }
    let _ = worker;
    podman::command()
        .args(["container", "exists", &format!("sentinel-{attempt}")])
        .status()
        .unwrap()
        .success()
}

/// Starts one sandbox of this run's kind outside an attempt.
#[allow(clippy::too_many_arguments)]
pub fn start_sandbox(
    worker_dir: &Path,
    worker: WorkerId,
    attempt: AttemptId,
    image: &str,
    limits: Limits,
    workspace: &Path,
    store: &Store,
) -> Sandbox {
    match setup() {
        Some(setup) => Sandbox::Vm(Box::new(
            microvm::Vm::start(
                worker_dir,
                &setup,
                worker,
                attempt,
                image,
                limits,
                workspace,
                &[],
                store,
                Network::None,
            )
            .unwrap(),
        )),
        None => Sandbox::Container(Box::new(
            podman::Container::start(
                worker_dir,
                worker,
                attempt,
                image,
                limits,
                workspace,
                &[],
                store,
                Network::None,
            )
            .unwrap(),
        )),
    }
}
