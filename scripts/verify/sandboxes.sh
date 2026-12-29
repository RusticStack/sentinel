#!/usr/bin/env bash
# Runs the worker's tests that start real sandboxes: in rootless Podman, in microVMs, or first one, then the other.
#
#   scripts/verify/on-host.sh NAME 'scripts/verify/sandboxes.sh [podman|microvm] [-- nextest arguments]'
#
# MicroVMs need /dev/kvm, and firecracker and a vmlinux-VERSION in SENTINEL_ASSETS (/var/tmp/sv/assets on the
# verification hosts). SENTINEL_RUNNER_IMAGE, a digest-pinned runner image, adds the tests of runner mode.
set -uo pipefail
cd "$(dirname "$0")/../.."

which=all
case ${1:-} in podman | microvm) which=$1; shift ;; esac
[ "${1:-}" != -- ] || shift
suite=(cargo nextest run --locked --all-features -p sentinel-worker --run-ignored only --no-fail-fast)

# These need root, strace or dm-flakey; scripts/qualify runs them on a disposable machine.
left_out='binary(crash_consistency)'
runner='test(=a_configuration_over_the_workers_bound_is_refused_before_anything_exists) or test(=a_runner_sandbox_runs_once_and_leaves_nothing_behind)'
guests='test(=a_guest_runs_its_runner_once_and_leaves_nothing_behind)'
only_guests="binary(microvm) or binary(docker) or $guests or test(=a_condition_does_not_hash_the_checkout_when_the_copy_failed) or test(=an_artifact_that_could_not_be_copied_out_is_not_published_from_the_checkout) or test(=a_job_that_asks_for_docker_has_an_engine_in_every_step) or test(=a_step_runs_after_the_job_ran_out_of_time_within_its_own_limit) or test(=a_step_that_may_fail_may_use_up_its_own_time_but_not_the_jobs)"
if [ -z "${SENTINEL_RUNNER_IMAGE:-}" ]; then
  echo "left out: tests of a runner image (SENTINEL_RUNNER_IMAGE is not set)"
  left_out="$left_out or $runner or $guests"
fi

failed=0
if [ "$which" != microvm ]; then
  SENTINEL_PODMAN_TESTS=1 "${suite[@]}" -E "not ($left_out or $only_guests)" "$@" || failed=1
fi
if [ "$which" != podman ]; then
  assets=${SENTINEL_ASSETS:-/var/tmp/sv/assets}
  # Its configuration and build record lie beside it under the same name.
  kernels=("$assets"/vmlinux-*[0-9])
  for need in /dev/kvm "$assets/firecracker" "${kernels[-1]}"; do
    [ -e "$need" ] || { echo "microVM tests need $need" >&2; exit 1; }
  done
  cargo build --release --locked -p sentinel-agent --target x86_64-unknown-linux-musl || exit 1
  SENTINEL_MICROVM_TESTS=1 SENTINEL_FIRECRACKER=$assets/firecracker SENTINEL_GUEST_KERNEL=${kernels[-1]} \
    SENTINEL_GUEST_AGENT=${CARGO_TARGET_DIR:-$PWD/target}/x86_64-unknown-linux-musl/release/sentinel-agent \
    "${suite[@]}" -E "($only_guests or binary(end_to_end) or binary(step_results) or binary(slice) or binary(reuse_run) or binary(warm_build) or binary(secret_isolation)) and not ($left_out)" "$@" || failed=1
fi
exit $failed
