#!/usr/bin/env bash
# Checks on-host.sh against a host: all of a command's output arrives, with its exit code, and a run that was ended is no
# success.
#
#   scripts/verify/on-host-test.sh [-H kvm|reference|arm64|local]
set -euo pipefail
cd "$(dirname "$0")/../.."
name=on-host-test failed=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { code=0; scripts/verify/on-host.sh "$@" >"$work/out" || code=$?; }
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAILED: $1: $2 instead of $3"; failed=1; fi; }

# More than a connection holds, written just before the end.
seq 1 1000000 >"$work/expected"
for _ in 1 2 3; do
  run "$@" -f $name 'seq 1 1000000; exit 7'
  check "exit code" $code 7
  check "bytes of output" "$(wc -c <"$work/out")" "$(wc -c <"$work/expected")"
  check "the same output" "$(cksum <"$work/out")" "$(cksum <"$work/expected")"
done

scripts/verify/on-host.sh "$@" -f $name 'echo started; sleep 600' >"$work/out" 2>&1 &
until grep -q started "$work/out"; do sleep 1; done
scripts/verify/on-host.sh "$@" -k $name
code=0
wait $! || code=$?
check "exit code of a run that was ended" $code 143
scripts/verify/on-host.sh "$@" -d $name
exit $failed
