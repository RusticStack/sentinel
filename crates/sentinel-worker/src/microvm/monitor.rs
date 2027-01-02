//! The two programs that run a guest, and what differs between them: how a machine is described, how its state is saved and
//! how a saved one is started again. Both keep the guest's vsock in the same socket file and speak the same protocol on it,
//! and both answer HTTP on a socket.
//!
//! Every path is one inside the machine's chroot (`net::NETNS_SCRIPT`).

use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::Child,
};

use super::{
    CONTROL_TIMEOUT, CPU_CONFIG, Disk, GUEST_CID, JAIL_API, JAIL_CPU_CONFIG, JAIL_EMPTY,
    JAIL_ENGINE, JAIL_IMAGE, JAIL_INITRD, JAIL_KERNEL, JAIL_SCRATCH, JAIL_SNAPSHOT, JAIL_VSOCK,
    RESTORE_TIMEOUT, SNAPSHOT_TIMEOUT, System, fcapi, net, saved,
    snapshot::{self, Shape},
};
use crate::Result;

/// Where a Firecracker finds its description of the machine.
const JAIL_CONFIG: &str = "/vm.json";
/// Where Cloud Hypervisor writes what it saves: a directory that exists.
const JAIL_SAVED: &str = "/saved";

/// Which program runs the guests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Monitor {
    Firecracker(PathBuf),
    CloudHypervisor(PathBuf),
}

impl Monitor {
    pub fn program(&self) -> &Path {
        match self {
            Monitor::Firecracker(program) | Monitor::CloudHypervisor(program) => program,
        }
    }

    pub(super) fn name(&self) -> &'static str {
        match self {
            Monitor::Firecracker(_) => saved::VMM,
            Monitor::CloudHypervisor(_) => "cloud-hypervisor",
        }
    }

    /// Whether a guest can be shown the cached files themselves, on a drive that is put into it while it runs.
    pub(super) fn shares_caches(&self) -> bool {
        matches!(self, Monitor::Firecracker(_))
    }

    /// About what a snapshot of a guest with this much memory takes.
    pub(super) fn expected_bytes(&self, mib: u64) -> u64 {
        match self {
            Monitor::Firecracker(_) => saved::expected_bytes(mib),
            Monitor::CloudHypervisor(_) => mib << 20,
        }
    }

    /// The devices it opens, beside `/dev/kvm` and the one a network needs.
    pub(super) fn devices(&self) -> &'static [&'static str] {
        match self {
            Monitor::Firecracker(_) => &[],
            // What its guests' source of random numbers reads.
            Monitor::CloudHypervisor(_) => &["/dev/urandom"],
        }
    }

    /// The kernel command line of a Linux guest.
    pub(super) fn boot_args(&self, shape: &Shape) -> String {
        let mut args = match self {
            // A guest with memory above 4 GiB would set 64 MiB aside for devices that cannot reach there, and it has none.
            Monitor::Firecracker(_) => String::from(
                "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux i8042.dumbkbd quiet swiotlb=noforce",
            ),
            // Its devices are on a PCI bus.
            Monitor::CloudHypervisor(_) => String::from("console=ttyS0 reboot=k panic=1 quiet"),
        };
        if shape.net {
            args.push_str(&net::boot_args());
        }
        if shape.engine {
            args.push_str(&format!(" {}=1", sentinel_protocol::agent::ENGINE_ARG));
        }
        args
    }

    /// Prepares `dir`, the machine's chroot, for a cold boot, and returns the program's arguments. A `template` is to be
    /// saved.
    pub(super) fn boot(
        &self,
        dir: &Path,
        shape: &Shape,
        disk: Disk,
        template: bool,
    ) -> Result<Vec<OsString>> {
        let args = match self {
            Monitor::Firecracker(_) => {
                let mut config = firecracker_config(shape, &self.boot_args(shape));
                if template {
                    saved::track(&mut config);
                }
                fs::write(dir.join("cpu.json"), CPU_CONFIG)?;
                fs::write(
                    dir.join("vm.json"),
                    serde_json::to_vec_pretty(&config).map_err(io::Error::other)?,
                )?;
                strings(&["--api-sock", JAIL_API, "--config-file", JAIL_CONFIG])
            }
            Monitor::CloudHypervisor(_) => {
                cloud_hypervisor_args(shape, &self.boot_args(shape), disk, template)
            }
        };
        Ok(args)
    }

    /// Saves the machine that `launched` runs and leaves it paused: the state and the memory, as files of the chroot `dir`.
    /// Whoever wants it to end earlier ends the machine.
    pub(super) fn save(&self, launched: &Child, dir: &Path) -> Result<()> {
        if let Monitor::Firecracker(_) = self {
            return saved::save(launched, dir);
        }
        fs::create_dir(dir.join("saved"))?;
        let api = dir.join("api.sock");
        fcapi::call(&api, "PUT", "/api/v1/vm.pause", None, CONTROL_TIMEOUT)?;
        let to = serde_json::json!({ "destination_url": format!("file://{JAIL_SAVED}") });
        fcapi::call(
            &api,
            "PUT",
            "/api/v1/vm.snapshot",
            Some(&to),
            SNAPSHOT_TIMEOUT,
        )?;
        own_memory(&dir.join("saved/config.json"))
    }

    /// The files [`Self::save`] leaves, below the chroot. Their names in a snapshot are the last parts.
    pub(super) fn saved(&self) -> &'static [&'static str] {
        match self {
            Monitor::Firecracker(_) => &["state", "mem"],
            Monitor::CloudHypervisor(_) => &[
                "saved/config.json",
                "saved/state.json",
                "saved/memory-ranges",
            ],
        }
    }

    /// The arguments of a program that waits for [`Self::load`].
    pub(super) fn wait(&self) -> Vec<OsString> {
        match self {
            Monitor::Firecracker(_) => strings(&["--api-sock", JAIL_API]),
            Monitor::CloudHypervisor(_) => {
                let mut args = strings(&["--api-socket", JAIL_API]);
                args.extend(ends_with_the_guest());
                args
            }
        }
    }

    /// Starts the snapshot bound into the chroot of `dir`. Its memory is mapped copy-on-write, so the file is shared by
    /// all its machines and changed by none.
    pub(super) fn load(&self, dir: &Path) -> Result<()> {
        let (path, body) = match self {
            Monitor::Firecracker(_) => (
                "/snapshot/load",
                serde_json::json!({
                    "snapshot_path": format!("{JAIL_SNAPSHOT}/state"),
                    "mem_backend": { "backend_path": format!("{JAIL_SNAPSHOT}/mem"), "backend_type": "File" },
                    "resume_vm": true,
                }),
            ),
            Monitor::CloudHypervisor(_) => (
                "/api/v1/vm.restore",
                serde_json::json!({
                    "source_url": format!("file://{JAIL_SNAPSHOT}"),
                    "memory_restore_mode": "CopyOnWrite",
                    "resume": true,
                }),
            ),
        };
        fcapi::call(
            &dir.join("api.sock"),
            "PUT",
            path,
            Some(&body),
            RESTORE_TIMEOUT,
        )
        .map(drop)
    }
}

fn strings(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// The guest gets the image (read-only), its scratch disk, the vsock the agent speaks on and the CPU configuration, so it
/// sees no hardware virtualization (`/dev/kvm` and nested KVM stay off). A network interface is attached only to a guest the
/// worker granted egress; nothing else is.
fn firecracker_config(shape: &Shape, boot_args: &str) -> serde_json::Value {
    let mut config = serde_json::json!({
        "boot-source": {
            "kernel_image_path": JAIL_KERNEL,
            "initrd_path": JAIL_INITRD,
            "boot_args": boot_args,
        },
        "drives": [
            { "drive_id": "image", "path_on_host": JAIL_IMAGE, "is_root_device": false, "is_read_only": true },
            { "drive_id": "scratch", "path_on_host": JAIL_SCRATCH, "is_root_device": false, "is_read_only": false },
        ],
        "machine-config": { "vcpu_count": shape.vcpus, "mem_size_mib": shape.mib, "smt": false },
        "cpu-config": JAIL_CPU_CONFIG,
        "vsock": { "guest_cid": GUEST_CID, "uds_path": JAIL_VSOCK },
    });
    if shape.engine
        && let Some(drives) = config["drives"].as_array_mut()
    {
        drives.push(serde_json::json!({
            "drive_id": "engine", "path_on_host": JAIL_ENGINE, "is_root_device": false, "is_read_only": true
        }));
    }
    // The last one, where the agent looks for it.
    if let Some(drives) = config["drives"].as_array_mut() {
        drives.push(serde_json::json!({
            "drive_id": "caches", "path_on_host": JAIL_EMPTY, "is_root_device": false, "is_read_only": true,
            "image_format": "Vmdk"
        }));
    }
    if shape.net {
        config["network-interfaces"] = net::interface();
    }
    config
}

/// By default Cloud Hypervisor starts a guest that resets itself again, as one whose kernel panicked does.
fn ends_with_the_guest() -> Vec<OsString> {
    strings(&["--guest-reset-action", "exit-vmm"])
}

/// The same machine for Cloud Hypervisor. What it would add by itself is switched off or harmless: a console, and a source
/// of random numbers that reads the host's.
///
/// Windows finds its firmware where a Linux guest has its kernel, and its disk where a Linux guest has its scratch disk.
fn cloud_hypervisor_args(
    shape: &Shape,
    boot_args: &str,
    disk: Disk,
    template: bool,
) -> Vec<OsString> {
    let windows = shape.system == System::Windows;
    let mut args = strings(&["--api-socket", JAIL_API]);
    let mut add = |name: &str, value: String| args.extend([name.into(), value.into()]);
    if windows {
        add("--firmware", JAIL_KERNEL.into());
    } else {
        add("--kernel", JAIL_KERNEL.into());
        add("--initramfs", JAIL_INITRD.into());
        add("--cmdline", boot_args.into());
        add("--vsock", format!("cid={GUEST_CID},socket={JAIL_VSOCK}"));
    }
    // Without `nested=off` the guest would see the hardware's virtualization. Windows keeps its time and its spin locks by
    // the interfaces of Hyper-V.
    let hyperv = if windows { ",kvm_hyperv=on" } else { "" };
    add("--cpus", format!("boot={},nested=off{hyperv}", shape.vcpus));
    // Of shared memory the monitor saves only the pages the guest has touched ([`own_memory`]).
    let shared = if template { ",shared=on" } else { "" };
    add("--memory", format!("size={}M{shared}", shape.mib));
    add("--serial", "tty".into());
    add("--console", "off".into());
    add("--rng", "src=/dev/urandom".into());
    if shape.net {
        add("--net", format!("tap={},mac={}", net::TAP, net::GUEST_MAC));
    }
    args.extend(ends_with_the_guest());
    // One option with several values, in the order in which the guest names its disks.
    args.push("--disk".into());
    if windows {
        let kind = match disk {
            Disk::Image => "raw",
            // More queues than one do not work with files below the disk.
            _ => "qcow2,backing_files=on,num_queues=1",
        };
        args.push(format!("path={JAIL_SCRATCH},image_type={kind}").into());
        return args;
    }
    args.push(format!("path={JAIL_IMAGE},readonly=on,image_type=raw").into());
    args.push(format!("path={JAIL_SCRATCH},image_type=raw").into());
    if shape.engine {
        args.push(format!("path={JAIL_ENGINE},readonly=on,image_type=raw").into());
    }
    args
}

/// Gives the machines that start from a snapshot memory of their own, which the file of the saved memory can be mapped into.
/// That of the saved machine was shared.
fn own_memory(config: &Path) -> Result<()> {
    let mut saved: serde_json::Value =
        serde_json::from_slice(&fs::read(config)?).map_err(io::Error::other)?;
    let shared = saved.pointer_mut("/memory/shared").ok_or_else(|| {
        crate::Error::Runtime("the snapshot does not say what memory it had".into())
    })?;
    *shared = false.into();
    fs::write(config, saved.to_string())?;
    Ok(())
}

/// Moves what was saved, and the disk as it was then, into `staged`.
pub(super) fn stage(monitor: &Monitor, dir: &Path, staged: &Path) -> io::Result<()> {
    for file in monitor.saved().iter().copied().chain([snapshot::SCRATCH]) {
        let name = Path::new(file).file_name().unwrap_or_default();
        fs::rename(dir.join(file), staged.join(name))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guest_is_given_no_way_to_nest_virtualization() {
        let mut shape = Shape {
            system: System::Linux,
            vcpus: 2,
            mib: 512,
            scratch_bytes: 1 << 30,
            net: false,
            engine: false,
        };
        let monitor = Monitor::Firecracker("firecracker".into());
        let config = firecracker_config(&shape, &monitor.boot_args(&shape));
        // A new top-level section (a device could carry /dev/kvm) must be reviewed against the isolation
        // contract before this test is changed.
        let mut sections: Vec<&str> = config
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        sections.sort_unstable();
        assert_eq!(
            sections,
            [
                "boot-source",
                "cpu-config",
                "drives",
                "machine-config",
                "vsock"
            ]
        );
        assert_eq!(config["cpu-config"], "/cpu.json");
        // Every path is inside the VMM's chroot: nothing names the worker's data directory, so a snapshot
        // that saves them restores wherever that directory has gone.
        assert_eq!(config["boot-source"]["kernel_image_path"], "/kernel");
        assert_eq!(config["boot-source"]["initrd_path"], "/initrd");
        assert_eq!(config["vsock"]["uds_path"], "/vsock.sock");
        let machine = config["machine-config"].as_object().unwrap();
        assert!(!machine.contains_key("cpu_template"));
        assert!(!config.to_string().to_ascii_lowercase().contains("kvm"));
        let drives = config["drives"].as_array().unwrap();
        assert_eq!(drives.len(), 3);
        assert_eq!(
            drives[0]["is_read_only"], true,
            "the job image is read-only"
        );
        assert_eq!(drives[0]["path_on_host"], "/image.ext4");
        assert_eq!(drives[1]["path_on_host"], "/scratch.ext4");
        assert_eq!(drives[2]["path_on_host"], "/empty.vmdk");
        assert_eq!(drives[2]["is_read_only"], true, "sealed caches are");
        assert_eq!(config["machine-config"]["vcpu_count"], 2);
        assert_eq!(config["machine-config"]["mem_size_mib"], 512);
        assert!(
            !config["boot-source"]["boot_args"]
                .as_str()
                .unwrap()
                .contains("sentinel.ip")
        );

        // A guest granted egress gets exactly one more section: its one network interface, backed by the tap.
        shape.net = true;
        let granted = firecracker_config(&shape, &monitor.boot_args(&shape));
        let mut sections: Vec<&str> = granted
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        sections.sort_unstable();
        assert_eq!(
            sections,
            [
                "boot-source",
                "cpu-config",
                "drives",
                "machine-config",
                "network-interfaces",
                "vsock"
            ]
        );
        assert_eq!(granted["network-interfaces"].as_array().unwrap().len(), 1);
        assert_eq!(granted["network-interfaces"][0]["host_dev_name"], net::TAP);
        assert!(
            granted["boot-source"]["boot_args"]
                .as_str()
                .unwrap()
                .contains("sentinel.ip=10.211.0.2/30")
        );
        assert!(!granted.to_string().to_ascii_lowercase().contains("kvm"));
    }

    #[test]
    fn cloud_hypervisor_gets_the_same_machine() {
        let mut shape = Shape {
            system: System::Linux,
            vcpus: 2,
            mib: 512,
            scratch_bytes: 1 << 30,
            net: false,
            engine: false,
        };
        let monitor = Monitor::CloudHypervisor("cloud-hypervisor".into());
        let of = |shape: &Shape, disk| {
            let args = cloud_hypervisor_args(shape, &monitor.boot_args(shape), disk, false);
            let args: Vec<_> = args
                .iter()
                .map(|a| a.to_str().unwrap().to_owned())
                .collect();
            args
        };
        let args = |shape: &Shape| of(shape, Disk::AsItIs);
        let names = |args: &[String]| {
            let mut names: Vec<_> = args
                .iter()
                .filter(|a| a.starts_with("--"))
                .cloned()
                .collect();
            names.sort();
            names
        };
        // A new option has to be looked at as a new section of the other one's configuration is.
        let closed = args(&shape);
        assert_eq!(
            names(&closed),
            [
                "--api-socket",
                "--cmdline",
                "--console",
                "--cpus",
                "--disk",
                "--guest-reset-action",
                "--initramfs",
                "--kernel",
                "--memory",
                "--rng",
                "--serial",
                "--vsock"
            ]
        );
        assert!(closed.contains(&"boot=2,nested=off".to_owned()));
        assert!(closed.contains(&"path=/image.ext4,readonly=on,image_type=raw".to_owned()));
        shape.net = true;
        shape.engine = true;
        let open = args(&shape);
        assert_eq!(names(&open).len(), names(&closed).len() + 1);
        assert!(open.contains(&"tap=vmtap,mac=06:00:0a:d3:00:02".to_owned()));
        assert!(
            open.last()
                .unwrap()
                .starts_with("path=/engine.ext4,readonly=on")
        );

        shape.system = System::Windows;
        shape.engine = false;
        let windows = args(&shape);
        assert_eq!(
            names(&windows),
            [
                "--api-socket",
                "--console",
                "--cpus",
                "--disk",
                "--firmware",
                "--guest-reset-action",
                "--memory",
                "--net",
                "--rng",
                "--serial"
            ]
        );
        assert!(windows.contains(&"boot=2,nested=off,kvm_hyperv=on".to_owned()));
        let disk = |kind| of(&shape, kind).pop().unwrap();
        for kind in [Disk::AsItIs, Disk::Disposable] {
            assert!(disk(kind).contains("image_type=qcow2,backing_files=on"));
        }
        assert_eq!(disk(Disk::Image), "path=/scratch.ext4,image_type=raw");
    }
}
