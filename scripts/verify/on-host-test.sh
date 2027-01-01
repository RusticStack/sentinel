#!/usr/bin/env bash
# Checks on-host.sh against a host: all of a command's output arrives, with its exit code, a run that was ended is no
# success, nor is one whose wait on the host ended early, one that writes while the disk of the machine is slow is
# ended, of two worktrees that use a name at once one is refused and the other tests its own files, and a name that is
# removed takes what it has built with it.
#
#   scripts/verify/on-host-test.sh [-H kvm|reference|arm64|local]
set -euo pipefail
cd "$(dirname "$0")/../.."
name=on-host-test failed=0
work=$(mktemp -d)
script=$PWD/scripts/verify/on-host.sh
cleanup() {
  for tree in one two; do git worktree remove --force "$work/$tree" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT
# Without the first line, which says what was tested.
run() { code=0; "$script" "$@" >"$work/all" || code=$?; tail -n +2 "$work/all" >"$work/out"; }
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAILED: $1: $2 instead of $3"; failed=1; fi; }

# More than a connection holds, written just before the end.
seq 1 1000000 >"$work/expected"
for _ in 1 2 3; do
  run "$@" -f $name 'seq 1 1000000; exit 7'
  check "exit code" $code 7
  check "bytes of output" "$(wc -c <"$work/out")" "$(wc -c <"$work/expected")"
  check "the same output" "$(cksum <"$work/out")" "$(cksum <"$work/expected")"
done

for tree in one two; do
  git worktree add -q --detach "$work/$tree"
  echo $tree >"$work/$tree/on-host-test.txt"
done
for round in 1 2 3 4 5; do
  for tree in one two; do
    (cd "$work/$tree" && code=0 && { "$script" "$@" -f $name 'cat on-host-test.txt; sleep 5' >"$work/$tree.out" 2>"$work/$tree.err" || code=$?; } &&
      echo $code >"$work/$tree.code") &
  done
  wait
  check "exit codes of two at once, round $round" "$(sort -n "$work"/{one,two}.code | xargs)" "0 75"
  for tree in one two; do
    if [ "$(cat "$work/$tree.code")" = 0 ]; then
      check "what $tree tested" "$(tail -n 1 "$work/$tree.out")" $tree
      check "what it says it tested" "$(head -n 1 "$work/$tree.out" | grep -c "/$tree, as ")" 1
    else
      check "why $tree was refused" "$(grep -c 'is still running a command' "$work/$tree.err")" 1
    fi
  done
done
check "refs left behind" "$(git for-each-ref "refs/verify-run/$name.*" | wc -l | xargs)" 0

scripts/verify/on-host.sh "$@" -f $name 'echo started; sleep 600' >"$work/out" 2>&1 &
until grep -q started "$work/out"; do sleep 1; done
scripts/verify/on-host.sh "$@" -k $name
code=0
wait $! || code=$?
check "exit code of a run that was ended" $code 143
# The wait on the host comes back with 0 while the run goes on. It does not reach a machine that is used without ssh.
mkdir "$work/bin"
cat >"$work/bin/ssh" <<'SSH'
#!/usr/bin/env bash
PATH=${PATH#*:}
early='exec 3<&0; early() { case "$*" in *--unit=sentinel-verify-on-host-test.service*) command "$@" <&3 & sleep 10 ;; *) command "$@" ;; esac; }
  sudo() { early sudo "$@"; }; systemd-run() { early systemd-run "$@"; };'
exec ssh "${@:1:$#-1}" "$early ${!#}"
SSH
chmod +x "$work/bin/ssh"
code=0
PATH=$work/bin:$PATH "$script" "$@" -f $name 'sleep 30' >"$work/out" 2>"$work/err" || code=$?
check "exit code when the wait ended early" $code 94
check "what it says then" "$(grep -c 'ended without its result' "$work/err")" 1
# No fsync takes less than nothing, so to the watcher every disk is slow.
export SENTINEL_VERIFY_WATCH=0
run "$@" -f $name 'for i in $(seq 60); do dd if=/dev/zero of=$TMPDIR/written bs=1M count=50 conv=fsync status=none; sleep 1; done' 2>"$work/err"
unset SENTINEL_VERIFY_WATCH
check "exit code of a run that the watcher ended" $code 143
check "what the watcher says" "$(grep -c 'ENDED BY THE WATCHER' "$work/err")" 1
run "$@" -f $name 'touch target/on-host-test'
scripts/verify/on-host.sh "$@" -d $name
run "$@" -f $name 'ls target/on-host-test 2>/dev/null | wc -l'
check "build results of a removed name" "$(xargs <"$work/out")" 0
scripts/verify/on-host.sh "$@" -d $name
exit $failed
