# sentinel-worker

An attempt runs in a rootless Podman container or in a Firecracker microVM. `attempt.rs` drives both through `sandbox::Sandbox`, so a change in behaviour has to hold, and be tested, in both. The guest's half is `sentinel-agent`; its messages are in `sentinel-protocol`.

## Tests with real sandboxes

```sh
scripts/verify/on-host.sh NAME 'SENTINEL_PODMAN_TESTS=1 cargo nextest run --locked --all-features -p sentinel-worker --run-ignored only --no-fail-fast -E "not binary(microvm)"'

scripts/verify/on-host.sh NAME '
  cargo build --release --locked -p sentinel-agent --target x86_64-unknown-linux-musl
  export SENTINEL_MICROVM_TESTS=1 SENTINEL_FIRECRACKER=/var/tmp/sv/assets/firecracker
  export SENTINEL_GUEST_KERNEL=$(ls /var/tmp/sv/assets/vmlinux-* | head -1)
  export SENTINEL_GUEST_AGENT=$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/sentinel-agent
  cargo nextest run --locked --all-features -p sentinel-worker --run-ignored only --no-fail-fast -E "binary(microvm) or binary(end_to_end) or binary(step_results)"'
```

A test whose environment is missing fails with the variable it wants; that is not a regression.

## Traps

- A job can replace anything it can write with a link, a FIFO or a huge file. Open such paths through a directory descriptor you hold, without following links, and with a size bound, as `attempt/output_exchange.rs` and `quota.rs` do.
- The worker can be killed at any instant. Whatever it creates (containers, scopes, tap devices, directories) must be findable and removable by `recovery` afterwards, including something that is still starting while recovery looks.
- Podman 4.9 to 6 are supported and differ in their Go templates and JSON. Ask for the least, and check the real output of the oldest and the newest.
- Restored cache files must never look newer than sources that changed. Build tools compare times, and a skipped rebuild is a false green. `tests/warm_build.rs` guards this.
- Which process the kernel kills when memory runs out differs between kernel versions.
