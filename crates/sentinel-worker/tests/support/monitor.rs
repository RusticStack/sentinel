//! The program that runs the guests of these tests.

use sentinel_worker::microvm::Monitor;

/// Cloud Hypervisor when `SENTINEL_CLOUD_HYPERVISOR` names one, else the Firecracker of `SENTINEL_FIRECRACKER`.
pub fn monitor() -> Monitor {
    let path = |name: &str| std::env::var_os(name).map(std::path::PathBuf::from);
    match path("SENTINEL_CLOUD_HYPERVISOR") {
        Some(program) => Monitor::CloudHypervisor(program),
        None => Monitor::Firecracker(
            path("SENTINEL_FIRECRACKER").expect("SENTINEL_FIRECRACKER is required"),
        ),
    }
}
