#!/bin/bash
# On the host, as the worker's account: box.sh WORK KEPT COMMAND...
# Runs COMMAND in the tools' file system, with a network that leads out but not to this machine.
set -euo pipefail
work=$1 kept=$2; shift 2
# A store of its own, so that nothing of it is ever among the images of jobs. Podman refuses a runroot of more than 50
# characters, and how long the way to the work is depends on the operator's data directory.
run=$XDG_RUNTIME_DIR/sentinel-windows-build
own=(podman --log-level=error --events-backend=none --root "$work/podman" --runroot "$run")
trap 'rm -rf "$run"' EXIT
rm -rf "$run"
"${own[@]}" build -q -t tools - <"$work/s/Containerfile" >/dev/null
mkdir "$work/root"
made=$("${own[@]}" create tools true)
"${own[@]}" export "$made" | "${own[@]}" unshare tar x -C "$work/root"
"${own[@]}" rm "$made" >/dev/null
# The command in the quotes is for the shell inside.
# shellcheck disable=SC2016
"${own[@]}" unshare bash -c 'echo $$ >"$1/outer"; exec unshare --mount --net --pid --fork --kill-child bash "$1/s/box-in.sh" "$@"' box "$work" "$kept" "$@" &
box=$!
# Everything inside goes with its first process, which goes with "outer" (--kill-child).
trap 'kill -KILL "$(cat "$work/outer")" $box 2>/dev/null || true; rm -rf "$run"' EXIT
inner='' net=''
until [ -n "$net" ] && [ "$net" != "$(readlink /proc/self/ns/net)" ]; do
  kill -0 $box
  sleep 0.05
  outer=$(cat "$work/outer" 2>/dev/null) && [ -n "$outer" ] || continue
  inner=$(pgrep -P "$outer" | head -n 1) || continue
  net=$(readlink "/proc/$inner/ns/net") || continue
done
pid=$XDG_RUNTIME_DIR/sentinel-windows-build.pid
pasta --quiet --config-net --ipv4-only --no-map-gw --no-dhcp --no-ndp --no-ra --no-dhcpv6 \
  -t none -u none -T none -U none --dns-forward 192.0.2.53 --pid "$pid" "$inner"
: >"$work/connected"
code=0
wait $box || code=$?
kill "$(cat "$pid")" 2>/dev/null || true
rm -f "$pid"
exit $code
