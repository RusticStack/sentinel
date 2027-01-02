#!/usr/bin/env bash
# Check the units in examples/ that update a controller and a worker: systemd accepts them, and their sandbox scores no
# worse than the recorded exposure. They replace programs and units as root, so they score far above the services.
#   scripts/release/check-update-units.sh
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
root=$(cd "$(dirname "$0")/../.." && pwd)
# The worst exposure score `systemd-analyze security` may report (0 = best, 10 = worst).
max_exposure=${MAX_EXPOSURE:-8.5}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for unit in sentinel-update sentinel-worker-update; do
  # No program of ours lies on this machine, and systemd looks whether it is there.
  sed 's|^ExecStart=[^ ]*|ExecStart=/bin/true|' "$root/examples/$unit.service" >"$work/$unit.service"
  cp "$root/examples/$unit.path" "$work/"
  said=$(systemd-analyze verify "$work/$unit.path" "$work/$unit.service" 2>&1 | grep -F "$unit" || true)
  [ -z "$said" ] || { echo "$said" >&2; die "systemd-analyze verify is not clean for $unit"; }
  exposure=$(systemd-analyze security --offline=true --no-pager "$work/$unit.service" 2>/dev/null \
    | sed -n 's/.*Overall exposure level for [^:]*: \([0-9.]*\).*/\1/p')
  [ -n "$exposure" ] || die "systemd-analyze security gave no overall exposure level"
  awk -v e="$exposure" -v m="$max_exposure" 'BEGIN { exit !(e <= m) }' \
    || die "$unit: overall exposure $exposure exceeds $max_exposure"
  echo "ok  $unit: accepted, overall exposure $exposure (limit $max_exposure)"
done
