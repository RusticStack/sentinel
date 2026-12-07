#!/usr/bin/env bash
# Takes the shared benchmark lock for a direct harness invocation. Contract runners already hold it and mark it.
bench_shared_lock() {
  [ -z "${SENTINEL_MICRO_CONTRACT_LOCK:-}" ] || return 0
  [ -z "${SENTINEL_BENCH_LOCK_CHILD:-}" ] || return 0
  export SENTINEL_BENCH_LOCK_CHILD=1
  exec flock -x -o "${SENTINEL_VERIFY_LOCK:-/var/tmp/sentinel-verify.lock}" "$0" "$@"
}
