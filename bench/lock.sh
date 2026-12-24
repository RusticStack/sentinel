#!/usr/bin/env bash
# Takes the shared benchmark lock for a direct harness invocation. Contract runners already hold it and mark it.
bench_shared_lock() {
  [ -z "${SENTINEL_MICRO_CONTRACT_LOCK:-}" ] || return 0
  [ -z "${SENTINEL_BENCH_LOCK_CHILD:-}" ] || return 0
  export SENTINEL_BENCH_LOCK_CHILD=1
  exec flock -x -o "${SENTINEL_VERIFY_LOCK:-/var/tmp/sentinel-verify.lock}" bash "$0" "$@"
}

# Refuses to measure on a host whose one-minute CPU pressure is already at or above 5%.
bench_idle_check() {
  local line avg
  line=$(sed -n 's/^some //p' "${SENTINEL_PRESSURE_FILE:-/proc/pressure/cpu}" 2>/dev/null | head -1)
  avg=$(printf '%s\n' "$line" | sed -n 's/.*avg60=\([0-9.]*\).*/\1/p')
  [ -n "$avg" ] || { echo "bench: cpu pressure is not readable; cannot prove an idle start" >&2; exit 3; }
  awk -v avg="$avg" 'BEGIN { exit !(avg < 5.0) }' || {
    echo "bench: host is not idle: cpu pressure avg60=$avg" >&2
    exit 75
  }
}
