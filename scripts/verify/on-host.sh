#!/usr/bin/env bash
# Runs a command against this checkout on a Linux verification host.
#
#   scripts/verify/on-host.sh [-H kvm|reference|arm64] [-x] [-f] <name> '<command>'
#
# Ships HEAD plus uncommitted and untracked files, then runs the command as the hosts' unprivileged
# account. <name> picks a persistent checkout and target directory on the host, so repeated runs build
# incrementally; use one per line of work. -x takes the host lock exclusively, for measurements.
# -f runs even when the host is under CPU pressure.
#
# The hosts also run production services. Everything here stays in /var/tmp/sv, at idle CPU and I/O
# priority, under a memory limit, and never as root.
#
# Needs in .env (git-ignored): SENTINEL_KVM_SSH, SENTINEL_REFERENCE_SSH or SENTINEL_ARM64_SSH, an ssh
# destination each; optional SENTINEL_SSH_CONFIG (ssh -F) and SENTINEL_VERIFY_USER (sentinel-verify).
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }

host=kvm lock=-s force=0
while getopts H:xfh opt; do
  case $opt in H) host=$OPTARG ;; x) lock=-x ;; f) force=1 ;; *) usage ;; esac
done
shift $((OPTIND - 1))
[ $# -eq 2 ] || usage
name=$1 command=$2
case $name in *[!a-z0-9-]* | '') echo "name: lower-case letters, digits and dashes" >&2; exit 2 ;; esac

cd "$(git rev-parse --show-toplevel)"
# Linked worktrees share the main checkout's .env.
env_file=.env
[ -f "$env_file" ] || env_file=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/.env
# shellcheck disable=SC1090
[ ! -f "$env_file" ] || . "$env_file"
case $host in
  kvm) dest=${SENTINEL_KVM_SSH:-} ;;
  reference) dest=${SENTINEL_REFERENCE_SSH:-} ;;
  arm64) dest=${SENTINEL_ARM64_SSH:-} ;;
  *) usage ;;
esac
[ -n "$dest" ] || { echo "no ssh destination for '$host' in $env_file" >&2; exit 2; }
user=${SENTINEL_VERIFY_USER:-sentinel-verify}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$(git rev-parse --git-path index)" "$work/index"
GIT_INDEX_FILE=$work/index git add -A
tree=$(GIT_INDEX_FILE=$work/index git write-tree)
export GIT_AUTHOR_NAME=verify GIT_AUTHOR_EMAIL=verify@sentinel.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
snapshot=$(git commit-tree "$tree" -p HEAD -m "snapshot on $(git rev-parse --short HEAD)")
git update-ref "refs/verify/$name" "$snapshot"
git bundle create -q "$work/bundle" "refs/verify/$name"

remote=$(cat <<'REMOTE'
set -uo pipefail
root=/var/tmp/sv/$1 lock=$2 force=$3
command=$(printf %s "$4" | base64 -d)
umask 022
mkdir -p "$root/tmp" || exit 90
cat >"$root/bundle" || exit 90
pressure=$(sed -n 's/^some .*avg60=\([0-9]*\).*/\1/p' /proc/pressure/cpu 2>/dev/null)
if [ "${pressure:-0}" -ge 40 ] && [ "$force" = 0 ]; then
  echo "host is busy (CPU pressure ${pressure}%); try later or pass -f" >&2
  exit 75
fi
export PATH=$HOME/.cargo/bin:$HOME/.local/bin:$PATH
# Every name has its own Podman runtime and storage: rootless Podman keeps one namespace-holding
# process per runtime directory, and it dies with the run that started it. Images already pulled by
# the account stay visible, read-only.
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export XDG_RUNTIME_DIR=$root/run CONTAINERS_STORAGE_CONF=$root/storage.conf
mkdir -p -m 700 "$XDG_RUNTIME_DIR" || exit 90
mkdir -p "$HOME/.local/share/containers/storage"
cat >"$CONTAINERS_STORAGE_CONF" <<CONF
[storage]
driver = "overlay"
runroot = "$root/run/containers"
graphroot = "$root/containers"
[storage.options]
additionalimagestores = ["$HOME/.local/share/containers/storage"]
CONF
# Tests with a store of their own pull their images anew, and Docker Hub's anonymous limit is per
# address. The account's file, not the environment: the worker starts Podman with a clean one.
registries=$HOME/.config/containers/registries.conf
[ -e "$registries" ] || { mkdir -p "${registries%/*}" && cat >"$registries" <<'CONF'; }
[[registry]]
location = "docker.io"
[[registry.mirror]]
location = "mirror.gcr.io"
CONF
export CARGO_TARGET_DIR=$root/target TMPDIR=$root/tmp CARGO_TERM_COLOR=never
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$(( ($(nproc) + 2) / 3 ))}
export GIT_CONFIG_COUNT=3
export GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=verify
export GIT_CONFIG_KEY_1=user.email GIT_CONFIG_VALUE_1=verify@sentinel.invalid
export GIT_CONFIG_KEY_2=init.defaultBranch GIT_CONFIG_VALUE_2=main
[ -d "$root/src/.git" ] || git init -q "$root/src" || exit 91
cd "$root/src" && git fetch -q "$root/bundle" "refs/verify/$1" && git checkout -q -f --detach FETCH_HEAD && git clean -qfd || exit 91
# Read-only, because the lock file can belong to another account. The command does not inherit it.
[ -e /var/tmp/sentinel-verify.lock ] || (umask 0; : >/var/tmp/sentinel-verify.lock)
exec 9</var/tmp/sentinel-verify.lock && flock "$lock" 9 || exit 92
bash -lc "$command" </dev/null 9<&-
REMOTE
)

ssh_command=(ssh)
[ -z "${SENTINEL_SSH_CONFIG:-}" ] || ssh_command+=(-F "$SENTINEL_SSH_CONFIG")
encoded=$(printf %s "$command" | base64 | tr -d '\n')
script=$(printf %s "$remote" | base64 | tr -d '\n')
"${ssh_command[@]}" "$dest" "\$([ \"\$(id -u)\" = 0 ] || echo sudo -n) systemd-run -q --pipe --wait --collect \
  -p User=$user -p PAMName=login -p WorkingDirectory=/var/tmp \
  -p Nice=19 -p CPUWeight=10 -p IOSchedulingClass=idle -p MemoryMax=40% -p TasksMax=16384 -p LimitNOFILE=65536 -p TimeoutStopSec=5 \
  /bin/bash -c 'eval \"\$(printf %s $script | base64 -d)\"' on-host $name $lock $force $encoded" <"$work/bundle"
