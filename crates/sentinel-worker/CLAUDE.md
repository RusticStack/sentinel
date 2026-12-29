# sentinel-worker

An attempt runs in a rootless Podman container or in a Firecracker microVM. `attempt.rs` drives both through `sandbox::Sandbox`, so a change in behaviour has to hold, and be tested, in both. The first process of both is `sentinel-agent`, which starts the steps; its messages are in `sentinel-protocol`.

## Tests with real sandboxes

```sh
scripts/verify/on-host.sh NAME 'scripts/verify/sandboxes.sh'                         # Podman, then microVMs
scripts/verify/on-host.sh NAME 'scripts/verify/sandboxes.sh microvm -- part_of_a_name'
scripts/verify/on-host.sh NAME 'scripts/verify/sandboxes.sh cloud-hypervisor'        # the same guests in the monitor of Windows
```

A test whose environment is missing fails with the variable it wants; that is not a regression.

## Traps

- A job can replace anything it can write with a link, a FIFO or a huge file. Open such paths through a directory descriptor you hold, without following links, and with a size bound, as `attempt/output_exchange.rs` and `quota.rs` do.
- The worker can be killed at any instant. Whatever it creates (containers, scopes, tap devices, directories) must be findable and removable by `recovery` afterwards, including something that is still starting while recovery looks.
- Podman 4.9 to 6 are supported and differ in their Go templates and JSON. Ask for the least, and check the real output of the oldest and the newest.
- Restored cache files must never look newer than sources that changed. Build tools compare times, and a skipped rebuild is a false green. `tests/warm_build.rs` guards this.
- Which process the kernel kills when memory runs out differs between kernel versions.
