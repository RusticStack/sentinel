#!/usr/bin/env bash
# Runs the worker's tests that start real sandboxes: in rootless Podman, in microVMs, or first one, then the other.
#
#   scripts/verify/on-host.sh NAME 'scripts/verify/sandboxes.sh [podman|microvm|cloud-hypervisor] [-- nextest arguments]'
#
# MicroVMs need /dev/kvm, and firecracker and a vmlinux-VERSION in SENTINEL_ASSETS (/var/tmp/sv/assets on the
# verification hosts). cloud-hypervisor runs the same guests with the program of that name in SENTINEL_ASSETS, which is
# no part of a run without arguments. SENTINEL_RUNNER_IMAGE, a digest-pinned runner image, adds the tests of runner mode.
set -uo pipefail
cd "$(dirname "$0")/../.."

which=all
case ${1:-} in podman | microvm | cloud-hypervisor) which=$1; shift ;; esac
[ "${1:-}" != -- ] || shift
suite=(cargo nextest run --locked --all-features -p sentinel-worker --run-ignored only --no-fail-fast)

triple=$(uname -m)-unknown-linux-musl
cargo build --release --locked -p sentinel-agent --target "$triple" || exit 1
export SENTINEL_AGENT=${CARGO_TARGET_DIR:-$PWD/target}/$triple/release/sentinel-agent

# The first need root, strace or dm-flakey; scripts/qualify runs them on a disposable machine. The others need a Windows,
# which no verification host has by itself.
left_out='binary(crash_consistency) or binary(windows)'
runner='test(=a_configuration_over_the_workers_bound_is_refused_before_anything_exists) or test(=a_runner_sandbox_runs_once_and_leaves_nothing_behind)'
guests='test(=a_guest_runs_its_runner_once_and_leaves_nothing_behind)'
only_guests="binary(microvm) or binary(cache_handover) or test(=the_verdict_of_a_microvm_job_does_not_wait_for_its_caches) or binary(docker) or $guests or test(=a_guest_runs_the_containers_that_a_runner_starts_for_a_job) or test(=a_condition_does_not_hash_the_checkout_when_the_copy_failed) or test(=an_artifact_that_could_not_be_copied_out_is_not_published_from_the_checkout) or test(=a_job_that_asks_for_docker_has_an_engine_in_every_step) or test(=docker_layers_come_back_from_the_cache_in_the_next_job) or test(=a_docker_job_names_the_engine_image_that_cannot_be_pulled) or test(=a_job_that_breaks_its_docker_engine_fails_by_itself)"
if [ -z "${SENTINEL_RUNNER_IMAGE:-}" ]; then
  echo "left out: tests of a runner image (SENTINEL_RUNNER_IMAGE is not set)"
  left_out="$left_out or $runner or $guests"
fi

failed=0
if [ "$which" = all ] || [ "$which" = podman ]; then
  SENTINEL_PODMAN_TESTS=1 "${suite[@]}" -E "not ($left_out or $only_guests)" "$@" || failed=1
fi
if [ "$which" != podman ]; then
  assets=${SENTINEL_ASSETS:-/var/tmp/sv/assets}
  # Its configuration and build record lie beside it under the same name.
  kernels=("$assets"/vmlinux-*[0-9])
  monitor=firecracker
  if [ "$which" = cloud-hypervisor ]; then
    monitor=$which
    export SENTINEL_CLOUD_HYPERVISOR=$assets/$monitor
  fi
  for need in /dev/kvm "$assets/$monitor" "${kernels[-1]}"; do
    [ -e "$need" ] || { echo "microVM tests need $need" >&2; exit 1; }
  done
  SENTINEL_MICROVM_TESTS=1 SENTINEL_FIRECRACKER=$assets/firecracker SENTINEL_GUEST_KERNEL=${kernels[-1]} \
    "${suite[@]}" -E "($only_guests or binary(end_to_end) or binary(exposed) or binary(handoff) or binary(k09) or binary(step_results) or binary(slice) or binary(reuse_run) or binary(warm_build) or binary(secret_isolation)) and not ($left_out)" "$@" || failed=1
fi
exit $failed
