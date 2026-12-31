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
# which no verification host has by itself, or measure for minutes how long others wait for a disk with a limit.
left_out='binary(crash_consistency) or binary(windows) or test(an_fsync_beside_a_large_copy_waits_for_seconds_only) or test(a_unit_that_writes_for_long_leaves_little_unwritten)'
runner='test(=a_configuration_over_the_workers_bound_is_refused_before_anything_exists) or test(=a_runner_sandbox_runs_once_and_leaves_nothing_behind)'
guests='test(=a_guest_runs_its_runner_once_and_leaves_nothing_behind)'
only_guests="binary(microvm) or binary(cache_handover) or test(=the_verdict_of_a_microvm_job_does_not_wait_for_its_caches) or binary(docker) or $guests or test(=a_guest_runs_the_containers_that_a_runner_starts_for_a_job) or test(=a_condition_does_not_hash_the_checkout_when_the_copy_failed) or test(=an_artifact_that_could_not_be_copied_out_is_not_published_from_the_checkout) or test(=a_job_that_asks_for_docker_has_an_engine_in_every_step) or test(=docker_layers_come_back_from_the_cache_in_the_next_job) or test(=a_docker_job_names_the_engine_image_that_cannot_be_pulled) or test(=a_job_that_breaks_its_docker_engine_fails_by_itself) or test(=an_image_that_a_job_builds_from_its_checkout_runs_as_a_user_of_its_own)"
only_podman='test(=an_image_built_from_a_checkout_runs_as_a_user_of_its_own)'
if [ -z "${SENTINEL_RUNNER_IMAGE:-}" ]; then
  echo "left out: tests of a runner image (SENTINEL_RUNNER_IMAGE is not set)"
  left_out="$left_out or $runner or $guests"
fi

# Podman without --transient-store, beside the tests, takes the image from containers that are just starting ("no /bin/sh").
# The first worker to start does call it so when a build from before left its database, which only matters here, where other
# tests run meanwhile. So the database is read without Podman, which would do the same.
database=$(podman --transient-store info --format '{{.Store.GraphRoot}}')/db.sql || exit 1
if [ -e "$database" ]; then
  if ! python3 -I - "$database" <<'PY'
import sqlite3, sys
db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
sys.exit(any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in ("ContainerConfig", "PodConfig", "VolumeConfig")))
PY
  then
    echo "Podman has containers, pods or volumes in $database: remove them first (podman --transient-store=false ps -a)" >&2
    exit 1
  fi
  rm "$database"
fi

# A Podman that was built without systemd manages the cgroups itself unless it is told, which is not what a worker has.
bus=/run/user/$(id -u)/bus
if [ -S "$bus" ] && [ "$(podman --transient-store info --format '{{.Host.CgroupManager}}')" = cgroupfs ]; then
  export DBUS_SESSION_BUS_ADDRESS=unix:path=$bus CONTAINERS_CONF_OVERRIDE
  CONTAINERS_CONF_OVERRIDE=$(mktemp) || exit 1
  printf '[engine]\ncgroup_manager = "systemd"\n' >"$CONTAINERS_CONF_OVERRIDE"
fi

failed=0
if [ "$which" = all ] || [ "$which" = podman ]; then
  SENTINEL_PODMAN_TESTS=1 cargo nextest run --locked --all-features -p sentinel-agent --run-ignored only || failed=1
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
    # Its guests get copies of the caches, so there is no drive to look for.
    left_out="$left_out or test(=a_sealed_cache_is_shown_to_the_guest_without_a_copy_and_only_changes_come_back)"
  fi
  for need in /dev/kvm "$assets/$monitor" "${kernels[-1]}"; do
    [ -e "$need" ] || { echo "microVM tests need $need" >&2; exit 1; }
  done
  # A test here writes up to 40 MB/s for snapshots, guest disks and caches. Where on-host.sh limits what the account
  # writes, more of them at once wait for the disk until their own deadlines pass, which says nothing about the worker.
  limit=$(grep -oE 'wbps=[0-9]+' "/sys/fs/cgroup/user.slice/user-$(id -u).slice/io.max" 2>/dev/null | cut -d= -f2 | sort -n | head -n 1)
  if [ -n "$limit" ] && [ -z "${NEXTEST_TEST_THREADS:-}" ]; then
    export NEXTEST_TEST_THREADS=$((limit < 50000000 ? 1 : limit / 25000000))
    echo "the account may write $((limit / 1000000)) MB/s: $NEXTEST_TEST_THREADS tests at once"
  fi
  SENTINEL_MICROVM_TESTS=1 SENTINEL_FIRECRACKER=$assets/firecracker SENTINEL_GUEST_KERNEL=${kernels[-1]} \
    "${suite[@]}" -E "($only_guests or binary(end_to_end) or binary(devices) or binary(exposed) or binary(file_modes) or binary(handoff) or binary(k09) or binary(step_results) or binary(slice) or binary(reuse_run) or binary(warm_build) or binary(secret_isolation)) and not ($left_out or $only_podman)" "$@" || failed=1
fi
exit $failed
