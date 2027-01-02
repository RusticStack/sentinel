# Sources and licences of the microVM files

This directory of the Sentinel x86_64 worker package carries programs that are not Sentinel's own code. No part of Windows is among them.

| File | What it is | Licence | Source |
|---|---|---|---|
| `firecracker` | Firecracker v1.19.0, the virtual machine monitor, unmodified from the upstream release | Apache-2.0 (`licenses/firecracker-LICENSE`, `licenses/firecracker-NOTICE`, `licenses/firecracker-THIRD-PARTY`) | https://github.com/firecracker-microvm/firecracker/tree/v1.19.0 (release archive `firecracker-v1.19.0-x86_64.tgz`, SHA-256 `400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a`, the checksum Firecracker publishes beside it) |
| `vmlinux` | the Linux 6.18.71 guest kernel, built with Firecracker's own CI guest configuration | GPL-2.0-only, with the Linux-syscall-note | see "Kernel source" below |
| `cloud-hypervisor` | Cloud Hypervisor v55.0, the monitor of the machines of Windows jobs, the static program of the upstream release (SHA-256 `ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59`), modified: the byte at 5756716 is 0x28 instead of 0x2e, so that Windows does its address translation flushes itself | Apache-2.0 and BSD-3-Clause (`licenses/cloud-hypervisor-Apache-2.0`, `licenses/cloud-hypervisor-BSD-3-Clause`) | https://github.com/cloud-hypervisor/cloud-hypervisor/tree/v55.0, whose `Cargo.lock` names the libraries inside it |
| `CLOUDHV.fd` | the UEFI firmware of those machines, from the releases of Cloud Hypervisor's EDK II, unmodified | BSD-2-Clause-Patent (`licenses/CLOUDHV-License.txt`) | https://github.com/cloud-hypervisor/edk2/tree/ch-97eeb7b09 |
| `sentinel-agent.exe` | Sentinel's own agent in those machines, when the package was built with it. Microsoft's Visual C++ runtime is linked into it, as into every program that brings its own | that of Sentinel, and Microsoft's for the runtime | the commit in `BUILD-INFO` |

## Kernel source

The kernel is GPL-2.0-only. The complete corresponding source for `vmlinux` is:

1. the upstream tarball https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.71.tar.xz (SHA-256 `d11c81147c62c5e79497a5b21c53e157cc76ffca768b677f52d8433664896536`, from kernel.org's `sha256sums.asc`), unmodified;
2. the build configuration `vmlinux.config`, in this directory, which is Firecracker's `resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config` at tag v1.19.0 after `make olddefconfig`;
3. the build script `build-kernel.sh`, in this directory, which applies no patches.

Written offer: for at least three years after a release, anyone who received `vmlinux` from it may request the corresponding source, as one archive, from the project's issue tracker at https://github.com/RusticStack/sentinel/issues, and it will be supplied at no more than the cost of providing it. The three items above are normally enough to rebuild the kernel: `./build-kernel.sh <output directory>` (needs `podman` and network access) writes `vmlinux-6.18.71`, and with the same compiler version, which `vmlinux.build` records, it produces the digest in `SHA256SUMS` and the release manifest.

## Checking the files

`SHA256SUMS` lists the files a microVM needs and the kernel's configuration. The release manifest (`release-manifest.json`) carries the same digests under `helpers`; `scripts/release/verify-manifest.py` checks them.
