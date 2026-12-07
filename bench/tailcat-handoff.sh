#!/usr/bin/env bash
# Measured live Tailcat hand-off profile: enough allow-list changes for a distribution while keeping one contract
# run bounded; the underlying ignored test still defaults to its larger soak when these variables are not set.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export SENTINEL_TAILCAT_LIVE_CUTS="${SENTINEL_TAILCAT_LIVE_CUTS:-2}"
export SENTINEL_TAILCAT_LIVE_CHANGES="${SENTINEL_TAILCAT_LIVE_CHANGES:-8}"
export SENTINEL_TAILCAT_LIVE_STALLS="${SENTINEL_TAILCAT_LIVE_STALLS:-4}"
export SENTINEL_TAILCAT_LIVE_LOSSY="${SENTINEL_TAILCAT_LIVE_LOSSY:-4}"
export SENTINEL_TAILCAT_LIVE_OLDER="${SENTINEL_TAILCAT_LIVE_OLDER:-4}"
exec bash "$here/run-ignored.sh" "$@"
