#!/usr/bin/env bash
# Runs a command against this checkout on a Linux verification host.
#
#   scripts/verify/on-host.sh [-H kvm|reference|arm64|local] [-x] [-f] [-p] <name> '<command>'
#   scripts/verify/on-host.sh [-H kvm|reference|arm64|local] -k|-d <name>
#
# Ships HEAD plus uncommitted and untracked files, then runs the command as the hosts' unprivileged
# account. <name> picks a persistent checkout on the host, so repeated runs build incrementally; use one per
# line of work, and -d removes it once the work is merged. What one name has compiled, the others reuse (mbx).
# -p builds without that cache and keeps nothing: for the suite before a merge. -x takes the host lock
# exclusively, for measurements. Without -H it runs on reference; -H kvm is for what needs KVM.
# The first line of the output says which commit of which worktree was checked out.
# -f runs even when the host is under CPU pressure. A machine takes one run per three cores, kvm
# one and reference two, and the others wait in the order they came and say who is on. A name runs one command at a time; -k ends the one
# that is running or waiting. A command that runs longer than SENTINEL_VERIFY_MAX seconds (5400) is ended.
# The exit code is the command's, and 0 only when the run has ended and said so itself; else it is 94.
#
# The hosts also run production services. A command runs at idle CPU and I/O priority and never as root. All runs
# together share one slice with a bound on processors and memory. On the servers a run sees a file system of its
# own as /var/tmp and as the account's home, and can write nowhere else on the disk. It lies in one file of a fixed size, which
# this script makes, mounts again after a restart of the machine, and fills with the tools of the account. The limit on
# writes is on its loop device alone, and must never be on the disk of the machine: the journal of the shared file system
# would wait for the data that the limit holds back, and with it every fsync of every database there.
# Beside every run a watcher measures what an fsync on the machine's own file system takes. When they
# take long while the tests write more than the rest of the machine, the run is ended with exit code 143 and a line that
# says so.
#
# Needs in .env (git-ignored): SENTINEL_KVM_SSH, SENTINEL_REFERENCE_SSH or SENTINEL_ARM64_SSH, an ssh
# destination each; SENTINEL_LOCAL_SSH for a machine of your own, which can be wsl:DISTRIBUTION on Windows;
# optional SENTINEL_SSH_CONFIG (ssh -F), SENTINEL_VERIFY_USER (sentinel-verify) and SENTINEL_VERIFY_WATCH, the
# milliseconds of the watcher.
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }

# Not kvm: that one also runs the controller, so nothing is to land there because nobody named a host.
host=reference lock=-s force=0 end=0 plain=0
while getopts H:xfpkdh opt; do
  case $opt in H) host=$OPTARG ;; x) lock=-x ;; f) force=1 ;; p) plain=1 ;; k) end=1 ;; d) end=2 ;; *) usage ;; esac
done
shift $((OPTIND - 1))
[ $# -eq $((end ? 1 : 2)) ] || usage
name=$1 command=${2:-}
case $name in *[!a-z0-9-]* | '') echo "name: lower-case letters, digits and dashes" >&2; exit 2 ;; esac

cd "$(git rev-parse --show-toplevel)"
# Linked worktrees share the main checkout's .env.
env_file=.env
[ -f "$env_file" ] || env_file=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/.env
# shellcheck disable=SC1090
[ ! -f "$env_file" ] || . "$env_file"
# What all runs of a host may use together: the processors, a third of the machine always left, the memory, and how many
# runs are on at once (nothing: one per three cores). `containers` bounds what the tests start beside their run. On
# reference and arm64 both bounds, those of the worker there and what the services use add up to less than the memory,
# because a service that finds none left is ended. None of it goes to the swap, which is on the disk of the services, where
# no limit on writing holds, so the memory has to hold the largest link: that of the release takes more than 3 GB. How much may
# wait to be written follows from the memory.
# `own` is the size of the runs' own file system in GiB, `keep` what has to stay free beside it, `write` the MB a second
# it takes from the runs, `write_containers` those it takes from what they start in containers and microVMs (what the
# worker there may write comes on top; kvm compiles nothing, so most of it goes to the microVMs), and `watch` the
# milliseconds that 99 of 100 fsyncs of the machine have to stay below.
# On kvm 12 to 23 are the second threads of 0 to 11. Two processors cannot be divided by naming them.
own= keep= write= write_containers= watch=
case $host in
  kvm) dest=${SENTINEL_KVM_SSH:-} processors=0-7,12-19 quota=1600% memory='MemoryHigh=26% MemoryMax=30% MemorySwapMax=0' containers='MemoryHigh=20% MemoryMax=25% MemorySwapMax=0' runs=1 watch=50 own=150 keep=200 write=25 write_containers=50 ;;
  reference) dest=${SENTINEL_REFERENCE_SSH:-} processors=0-7 quota=800% memory='MemoryHigh=20% MemoryMax=25% MemorySwapMax=0' containers='MemoryHigh=5% MemoryMax=7% MemorySwapMax=0' runs=2 watch=50 own=150 keep=200 write=30 write_containers=15 ;;
  arm64) dest=${SENTINEL_ARM64_SSH:-} processors= quota=130% memory='MemoryHigh=34% MemoryMax=38% MemorySwapMax=0' containers='MemoryHigh=7% MemoryMax=10% MemorySwapMax=0' runs= watch=50 own=25 keep=40 write=15 write_containers=7 ;;
  local) dest=${SENTINEL_LOCAL_SSH:-} processors= quota= memory='MemoryHigh=45% MemoryMax=50%' containers='MemoryHigh=20% MemoryMax=25%' runs= ;;
  *) usage ;;
esac
watch=${SENTINEL_VERIFY_WATCH:-$watch}
[ -n "$dest" ] || { echo "no ssh destination for '$host' in $env_file" >&2; exit 2; }
user=${SENTINEL_VERIFY_USER:-sentinel-verify}
# Without the keepalive a connection that died under a long run is waited for until someone notices.
ssh_command=(ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=4)
[ -z "${SENTINEL_SSH_CONFIG:-}" ] || ssh_command+=(-F "$SENTINEL_SSH_CONFIG")
on_host() {
  case $dest in
    # In base64, because Windows has quoting rules of its own.
    wsl:*) MSYS_NO_PATHCONV=1 wsl.exe -d "${dest#wsl:}" -u root -e bash -c "eval \$(echo $(printf 'eval "$(echo %s | base64 -d)"' "$(printf %s "$1" | base64 | tr -d '\n')" | base64 | tr -d '\n') | base64 -d)" ;;
    *) "${ssh_command[@]}" "$dest" "$1" ;;
  esac
}
unit=sentinel-verify-$name.service
as_root='$([ "$(id -u)" = 0 ] || echo sudo -n)'
# Beside system.slice, so that the weight of all runs together stands against that of all services together. Containers and
# microVMs of the tests run under the account's own service manager, in its slice, and are bounded there a second time.
slice=sentinelverify.slice

# Scripts travel as arguments, and Windows takes 32767 characters for a whole command.
packed() { printf %s "$1" | gzip -9n | base64 | tr -d '\n'; }

# `tmp` is where the host finds what a run sees as /var/tmp.
tmp=/var/tmp disk=/var/lib/sentinel-verify ready=: place= limit=IOWriteBandwidthMax= limit_containers=IOWriteBandwidthMax=
if [ -n "$own" ]; then
  tmp=$disk/tmp
  ready=$(cat <<'READY'
set -euo pipefail
disk=$1 size=$2 keep=$3 user=$4 slice=$5 write=$6
exec 3>/run/sentinel-verify.disk
flock 3
if ! mountpoint -q "$disk"; then
  if [ ! -e "$disk.img" ]; then
    rm -f "$disk.img.new"
    # What a worker's file may still take is not free, though df says so.
    promised=$(stat -c '%s %b' "${disk%/*}"/sentinel-*.img 2>/dev/null | awk '{ sum += $1 - $2 * 512 } END { printf "%d", sum / 1073741824 }') || true
    free=$(($(df --output=avail -BG "${disk%/*}" | tail -n 1 | tr -dc 0-9) - promised))
    [ $((free - size)) -ge "$keep" ] || { echo "nothing was started: ${free} GiB are free, and beside the $size for the tests $keep have to stay" >&2; exit 1; }
    (umask 077; fallocate -l "${size}G" "$disk.img.new")
    # The file reads as zeros, so the journal is not written. To discard would give the reserved space back.
    # A kernel mounts a file system read-only when it does not know verity, and ext4 lists what it knows once it is loaded.
    modprobe -q ext4 || true
    features=
    [ ! -e /sys/fs/ext4/features/encryption ] || features=encrypt
    [ ! -e /sys/fs/ext4/features/verity ] || features=${features:+$features,}verity
    format=(mkfs.ext4 -q -m 0 -E nodiscard,lazy_journal_init=1)
    { [ -n "$features" ] && "${format[@]}" -O "$features" "$disk.img.new"; } || "${format[@]}" "$disk.img.new"
    mv "$disk.img.new" "$disk.img"
  fi
  mkdir -p "$disk"
  mount -o loop,noatime "$disk.img" "$disk"
fi
device=$(findmnt -nro SOURCE "$disk")
case $device in /dev/loop*) ;; *) echo "$disk is on $device and not on a file of its own" >&2; exit 1 ;; esac
# Without it the data waits in the machine's memory a second time and is written from there without a limit.
[ "$(losetup -nO DIO "$device" | tr -d ' ')" = 1 ] || losetup --direct-io=on "$device"
# What the limit holds back waits in memory, and every fsync on this disk behind it, for minutes without a bound: longer than
# some kernels wait before they restart the machine. As the worker does it for its own disk (host/disk.rs), and like there
# only for such a kernel: a linker under the bound can write the same pages for an hour.
bytes=$((write * 50000000)) strict=$(cat /proc/sys/kernel/hung_task_panic 2>/dev/null || echo 0)
(cd "/sys/class/bdi/$(mountpoint -d "$disk")" && echo 0 >min_ratio && echo 100 >max_ratio && most=$(($(cat max_bytes) / 2)) &&
  if [ "$strict" = 0 ]; then
    echo 0 >strict_limit
  else
    { [ "$bytes" -le "$most" ] || bytes=$most; } && echo "$bytes" >max_bytes && echo "$bytes" >min_bytes && echo 1 >strict_limit
  fi) || { echo "nothing was started: what waits for $disk cannot be bounded" >&2; exit 1; }
[ -d "$disk/tmp" ] || install -d -m 1777 "$disk/tmp"
# align-toolchain.sh removes the mark when it has changed the tools.
if [ ! -e "$disk/tools" ]; then
  install -d -o "$user" -g "$user" -m 750 "$disk/home"
  systemd-run -q --pipe --wait --collect --slice="$slice" -p User="$user" -p Nice=19 -p IOSchedulingClass=idle \
    -p "IOWriteBandwidthMax=$device 25M" -p MemoryMax=1G /bin/bash -o pipefail -c \
    'cd && tar -c --exclude=./.local/share/containers --exclude=./.ssh . | tar -x -C "$1"' tools "$disk/home" </dev/null >&2
  : >"$disk/tools"
fi
READY
)
  ready="$as_root bash -c \"\$(echo $(packed "$ready") | base64 -d | gunzip)\" ready $disk $own $keep $user $slice $write"
  place="-p BindPaths=$tmp:/var/tmp -p BindPaths=$disk/home:\$(getent passwd $user | cut -d: -f6) -p ProtectSystem=strict"
  # Cleared first, because the number of the device can change.
  limit="IOWriteBandwidthMax= \"IOWriteBandwidthMax=\$(findmnt -nro SOURCE $disk) ${write}M\""
  limit_containers="IOWriteBandwidthMax= \"IOWriteBandwidthMax=\$(findmnt -nro SOURCE $disk) ${write_containers}M\""
fi

if [ $end = 1 ]; then
  on_host "systemctl -q is-active $unit || { echo 'nothing runs under that name'; exit 0; }; $as_root systemctl stop $unit && echo ended"
  exit
fi
if [ $end = 2 ]; then
  on_host "! systemctl -q is-active $unit || { echo '$name is running a command: end it with -k $name' >&2; exit 75; }; \
    $ready || exit 90; \
    $as_root systemd-run -q --pipe --wait --collect --slice=$slice $place -p User=$user -p Nice=19 -p IOSchedulingClass=idle \
      /bin/sh -c '[ ! -x ~/.local/bin/mbx ] || MBX_CACHE_DIR=/var/tmp/sv/.mbx ~/.local/bin/mbx clean /var/tmp/sv/$name/src'; \
    $as_root rm -rf --one-file-system $tmp/sv/$name $tmp/sentinel-verify.name.$name && echo removed"
  exit
fi

# The disk of a WSL distribution is a file that only grows, on the drive it was installed on, and the swap file is in the
# account's own Temp, whatever TEMP says. A drive that runs full takes Windows with it.
room=
case $dest in wsl:*)
  folder=$(MSYS_NO_PATHCONV=1 reg.exe query 'HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss' /s | tr -d '\r' | awk -v wanted="${dest#wsl:}" '
    function found() { if (name == wanted) print path; name = path = "" }
    /^HKEY/ { found() }
    sub(/^ *DistributionName +REG_SZ +/, "") { name = $0 }
    sub(/^ *BasePath +REG_SZ +/, "") { path = $0 }
    END { found() }')
  [ -n "$folder" ] || { echo "WSL has no distribution ${dest#wsl:}" >&2; exit 2; }
  # What the swap file has taken already, it does not take again.
  swap=$(find "$(cygpath -u "$LOCALAPPDATA\\Temp")" -maxdepth 2 -name swap.vhdx -printf '%s\n' 2>/dev/null | sort -n | tail -n 1) || true
  for drive in "$LOCALAPPDATA\\Temp" "${folder#'\\?\'}"; do
    room=$(df -BG --output=avail "$(cygpath -u "$drive")" | tail -n 1 | tr -dc 0-9)
    [ $((room + ${swap:-0} / 1073741824)) -ge 15 ] || { echo "nothing was started: ${room} GB are free on the drive of $drive, and a run in WSL needs 15" >&2; exit 75; }
    swap=
  done
  ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"; [ -z "${ref:-}" ] || git update-ref -d "$ref"' EXIT
cp "$(git rev-parse --git-path index)" "$work/index"
GIT_INDEX_FILE=$work/index git add -A
tree=$(GIT_INDEX_FILE=$work/index git write-tree)
export GIT_AUTHOR_NAME=verify GIT_AUTHOR_EMAIL=verify@sentinel.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
snapshot=$(git commit-tree "$tree" -p HEAD -m "snapshot on $(git rev-parse --short HEAD)")
# A bundle takes nothing without a ref. All worktrees share them, so this one is of this run alone and nobody reads it back.
# One that a killed run left goes once no run can be that old.
git for-each-ref --format='%(committerdate:unix) %(refname) %(objectname)' refs/verify-run/ |
  awk -v old=$(($(date +%s) - 86400)) '$1 < old { print "delete", $2, $3 }' | git update-ref --stdin
ref=refs/verify-run/$name.$$.$snapshot
git update-ref "$ref" "$snapshot"
changed=$(git diff --name-only "$snapshot^" "$snapshot" | wc -l)
tested="on-host: $(git rev-parse --short "$snapshot^") ($(git branch --show-current | grep . || echo 'no branch')) and $((changed)) changed files of $PWD, as $(git rev-parse --short "$snapshot")"

remote=$(cat <<'REMOTE'
set -uo pipefail
# systemd takes the end by its signal for a success, and a run that was ended has passed nothing.
trap 'exit 143' TERM
root=/var/tmp/sv/$1 lock=$2 force=$3 limit=$4 plain=$5 runs=$6
command=$(printf %s "$7" | base64 -d) ref=$8 snapshot=$9 tested=$(printf %s "${10}" | base64 -d) room=${11} own=${12}
umask 022
# The cache keeps to its size, so names fill the disk.
if [ -n "$own" ] && [ "$(df --output=avail -BG /var/tmp | tail -n 1 | tr -dc 0-9)" -lt 5 ]; then
  echo "nothing was started: the disk of the tests is full; remove with -d what is not needed of: $(cd /var/tmp/sv && ls | xargs)" >&2
  exit 75
fi
mkdir -p "$root" || exit 90
cat >"$root/bundle" || exit 90
# Not nproc, which counts only what the runs may use.
all=$(getconf _NPROCESSORS_CONF)
pressure=$(sed -n 's/^some .*avg60=\([0-9]*\).*/\1/p' /proc/pressure/cpu 2>/dev/null)
if [ "${pressure:-0}" -ge 40 ] && [ "$force" = 0 ]; then
  echo "host is busy (CPU pressure ${pressure}%); try later or pass -f" >&2
  exit 75
fi
# Podman's pause process, microVMs and Chromium run in scopes of the account's service manager, which outlive this
# unit. The unit runs this at its end, however it ends. A scope is this name's when a process in it works in its
# directory or was started with one below it; Chromium wipes its environment and keeps the arguments.
cat >"$root/clean-up" <<'CLEAN' || exit 90
root=$1/
manager=/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service
find "$manager" -type d -name '*.scope' ! -name init.scope 2>/dev/null | while read -r scope; do
  while read -r pid; do
    case $(readlink "/proc/$pid/cwd" 2>/dev/null)/ in "$root"*) ours=1 ;; *) ours= ;; esac
    [ -n "$ours" ] || ! grep -qszF "=$root" "/proc/$pid/environ" "/proc/$pid/cmdline" || ours=1
    [ -z "$ours" ] || { echo 1 >"$scope/cgroup.kill"; break; }
  done <"$scope/cgroup.procs"
done 2>/dev/null
exit 0
CLEAN
# Every name has its own Podman storage, and every run a fresh runtime directory, like a reboot. With
# the unit's private /dev/shm, where Podman keeps one lock table per account, no run can block another. The
# directory is in the unit's private /tmp: AppArmor lets pasta open namespaces only there and in /run/user.
runtime=/tmp/run
# microVMs run in scopes of the account's own service manager, when it is up. Nothing here starts it: a
# login session would, along with whatever else that account has enabled.
[ ! -S "/run/user/$(id -u)/bus" ] || export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export XDG_RUNTIME_DIR=$runtime CONTAINERS_STORAGE_CONF=$root/storage.conf
mkdir -p -m 700 "$XDG_RUNTIME_DIR" || exit 90
cat >"$CONTAINERS_STORAGE_CONF" <<CONF
[storage]
driver = "overlay"
runroot = "$runtime/containers"
graphroot = "$root/containers"
CONF
# Containers leave files of other users behind.
rm -rf "${root:?}/tmp" 2>/dev/null || PATH=$HOME/.local/bin:$PATH podman --transient-store unshare rm -rf "$root/tmp"
mkdir -p "$root/tmp" || exit 90
# Tests with a store of their own pull their images anew, and Docker Hub's anonymous limit is per
# address. The account's file, not the environment: the worker starts Podman with a clean one.
registries=$HOME/.config/containers/registries.conf
[ -e "$registries" ] || { mkdir -p "${registries%/*}" && cat >"$registries" <<'CONF'; }
[[registry]]
location = "docker.io"
[[registry.mirror]]
location = "mirror.gcr.io"
CONF
# SENTINEL_TEST_DISK is for a test that writes more than memory should hold.
export TMPDIR=$root/tmp SENTINEL_TEST_DISK=$root/tmp CARGO_TERM_COLOR=never
# Fewer bytes to write. A command that needs the lines of a backtrace sets it to line-tables-only.
export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-0}
shims=$HOME/.local/share/mbx/bin
if [ "$plain" = 0 ] && [ -x "$shims/cargo" ]; then
  # One cache and one budget of processors and memory for the compilers of all runs together. It places the target
  # directories too, and removes the ones used longest ago when everything together is over its size.
  export MBX_CACHE_DIR=/var/tmp/sv/.mbx MBX_SUMMARY=short MBX_SAVINGS=off MBX_GC_AUTO=0
  size=$(($(df --output=size -BG /var/tmp | tail -n 1 | tr -dc 0-9) / $([ -n "$own" ] && echo 2 || echo 5)))
  # Where this disk is a file on another drive, that one has less room than this one says.
  [ -z "$room" ] || size=$((room / 2 < size ? room / 2 : size))
  export MBX_GC_MAX_TOTAL_SIZE=$((size < 100 ? size : 100))GiB
  # Not more memory than all runs may have, or the compilers it lets start hold each other up.
  budget=$(($(sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' /proc/meminfo) / 2560)) high=$(cat /sys/fs/cgroup/sentinelverify.slice/memory.high 2>/dev/null)
  case $high in '' | max) ;; *) high=$((high >> 20)); budget=$((high < budget ? high : budget)) ;; esac
  export MBX_SCHEDULER_CPUS=$((all * 2 / 3)) MBX_SCHEDULER_MEMORY=${budget}MiB
  export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$MBX_SCHEDULER_CPUS}
else
  shims=
  # What only a second build would use is not kept, so it is not written either.
  export CARGO_INCREMENTAL=0
  export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-$(((all + 2) / 3))}
fi
export GIT_CONFIG_COUNT=3
export GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=verify
export GIT_CONFIG_KEY_1=user.email GIT_CONFIG_VALUE_1=verify@sentinel.invalid
export GIT_CONFIG_KEY_2=init.defaultBranch GIT_CONFIG_VALUE_2=main
# One store of commits for all names, so that only what is new travels. 93 asks for everything.
commits=/var/tmp/sv/.commits
[ -d "$commits/objects" ] || git init -q --bare "$commits" || exit 91
git -C "$commits" -c gc.auto=0 -c maintenance.auto=false fetch -q --no-write-fetch-head "$root/bundle" "+$ref:refs/verify/$1" 2>"$root/fetch.log" || exit 93
[ -d "$root/src/.git" ] || git init -q "$root/src" || exit 91
echo "$commits/objects" >"$root/src/.git/objects/info/alternates"
# What the cache put there is not a build from nothing.
[ "$plain" = 0 ] || rm -rf "$root/src/target"
cd "$root/src" && git checkout -q -f --detach "$snapshot" && git clean -qfd || exit 91
echo "$tested"
# Read-only, because the lock file can belong to another account. The command does not inherit it.
[ -e /var/tmp/sentinel-verify.lock ] || (umask 0; : >/var/tmp/sentinel-verify.lock)
exec 9</var/tmp/sentinel-verify.lock || exit 92
# Everyone takes the turn before the lock and gives it back once inside. One that waits for the machine alone
# keeps the turn, so later arrivals queue behind it instead of holding the lock among themselves for ever.
[ -e /var/tmp/sentinel-verify.turn ] || (umask 0; : >/var/tmp/sentinel-verify.turn)
exec 8</var/tmp/sentinel-verify.turn || exit 92
# Who waits is told who is on. A run writes the file when it is let in, so the others are those that wait.
rm -f "$root/since"
tell() {
  local now on= waiting=0 run other minutes
  now=$(cut -d . -f 1 /proc/uptime)
  for run in /sys/fs/cgroup/sentinelverify.slice/sentinel-verify-*.service; do
    other=${run##*/sentinel-verify-} other=${other%.service}
    if [ "$other" = "$1" ]; then
      continue
    elif [ -s "/var/tmp/sv/$other/since" ]; then
      minutes=$(((now - $(cat "/var/tmp/sv/$other/since")) / 60))
      on="$on, $other for $minutes min$([ $minutes -lt 30 ] || echo ' (LONG)')"
    else
      waiting=$((waiting + 1))
    fi
  done
  on=${on#, }
  echo "on-host: $1 waits for its turn. On now: ${on:-nobody}. Waiting beside it: $waiting" >&2
}
{ sleep 10; while :; do tell "$1"; sleep 300; done; } 8<&- 9<&- &
teller=$!
set -e
flock -x 8
# So many runs share the machine, and the next one waits with the turn in its hand: more of them only make
# every test that measures time fail. A run that itself waits holds its place all the same, so a machine that has been
# idle for a while takes one more. The pause is what the pressure needs to show what the last one brought.
idle() {
  [ "$(sed -n 's/^some avg10=\([0-9]*\).*/\1/p' /proc/pressure/cpu)" -lt 15 ] &&
    awk '/^MemTotal/ { all = $2 } /^MemAvailable/ { free = $2 } END { exit free < all * 0.4 }' /proc/meminfo
}
if [ "$lock" = -s ]; then
  places=${runs:-$(((all + 2) / 3))} waited=0
  while :; do
    for place in $(seq "$places"); do
      place=/var/tmp/sentinel-verify.place.$place
      [ -e "$place" ] || (umask 0; : >"$place")
      exec 7<"$place"
      ! flock -n -x 7 || break 2
    done
    waited=$((waited + 1))
    if [ -z "$runs" ] && [ $waited -gt 20 ] && idle; then
      exec 7<&-
      break
    fi
    sleep 1
  done
fi
# Whoever wants the machine alone gives the turn back when a long run is in the way: nobody else would get in meanwhile.
until flock -w 180 "$lock" 9; do
  flock -u 8
  sleep 60
  flock -x 8
done
exec 8<&-
set +e
kill $teller
cut -d . -f 1 /proc/uptime >"$root/since"
# Whoever started this waits for it to change the bounds.
[ "$lock" = -s ] || { : >"$root/alone"; sleep 3; }
# The cache's cleaning takes the target directory of a checkout once no build is on in it, though the command may still need
# what it built. A build holds this lock, so the run does too. Any command of cargo makes the link, even one that fails.
if [ -n "$shims" ]; then
  [ -L target ] || PATH=$shims:$HOME/.cargo/bin:$PATH cargo check -q --offline --locked -p none >/dev/null 2>&1
  ! kept=$(readlink target) || { exec 6>>"$kept.lock" && flock -s 6; }
fi
# Through a file: a container the command leaves behind would hold a pipe, and this connection, open.
: >"$root/log"
# The limit counts from here, so that waiting for the machine costs a run nothing.
timeout -k 5 "$limit" bash -lc '
  # After the profile, which may name the runtime directory of a login session.
  PATH=${3:+$3:}$HOME/.cargo/bin:$HOME/.local/bin:$PATH
  for go in "$HOME"/.local/go-*/bin; do [ ! -d "$go" ] || PATH=$go:$PATH; done
  export XDG_RUNTIME_DIR=$1
  [ -S "/run/user/$(id -u)/bus" ] || unset DBUS_SESSION_BUS_ADDRESS
  cache=$3
  cargo() {
    # mbx runs an alias that holds a -- without the cache.
    case ${1:-} in lint | lint-linux) set -- $(sed -n "s/^$1 = \"\(.*\)\"$/\1/p" .cargo/config.toml) "${@:2}" ;; esac
    # Test data in memory: most of the time of the suite goes into waiting for the disk to confirm writes. Not for
    # the ignored tests, which bring container images and virtual machines, and not with -p.
    case "$cache:$* " in
      :* | *"--run-ignored "* | *"--ignored "*) command cargo "$@" ;;
      *:nextest\ * | *:test*) mkdir -p /dev/shm/tmp && TMPDIR=/dev/shm/tmp command cargo "$@" ;;
      *) command cargo "$@" ;;
    esac
  }
  eval "$2"
' command "$runtime" "$command" "$shims" </dev/null >"$root/log" 2>&1 9<&- 7<&- 6>&- &
# Not tail --pid: the one of uutils stops when the command does and leaves out what it had not read by then. Here every look
# that finds the command gone is followed by one more read to the end.
exec 5<"$root/log"
lost= running=1
while [ -n "$running" ]; do
  kill -0 $! 2>/dev/null || running=
  cat <&5 || lost=1
  [ -z "$running" ] || sleep 0.2
done
wait $!
code=$?
# Nobody can tell from an output with a hole that all went well.
[ -z "$lost" ] || [ $code != 0 ] || code=74
[ "$plain" = 0 ] || rm -rf "${root:?}/src/target"
# Here, because everything the run leaves in the background ends with it. It cleans down to three quarters of the limit, as
# more comes before the next cleaning; a run that left that much by itself does not wait for that one.
if [ -n "$shims" ]; then
  # What is locked is left out, and this run needs its own target directory no longer.
  exec 6>&-
  quarter=$((${MBX_GC_MAX_TOTAL_SIZE%GiB} / 4)) left=$(du -sDk target 2>/dev/null | cut -f 1)
  if [ -z "$(find "$MBX_CACHE_DIR/swept" -mmin -10 2>/dev/null)" ] || [ "${left:-0}" -ge $((quarter << 20)) ]; then
    MBX_GC_MAX_TOTAL_SIZE=$((quarter * 3))GiB MBX_TARGET_MAX_AGE=2d MBX_GC_INCREMENTAL_MAX_AGE=2d \
      "$HOME/.local/bin/mbx" gc >"$root/gc.log" 2>&1 7<&- && touch "$MBX_CACHE_DIR/swept"
  fi
fi
# The last thing a run does. The ref is of this run alone, so what an earlier one left is no answer.
echo "$ref $code" >"$root/code"
exit $code
REMOTE
)

encoded=$(printf %s "$command" | base64 | tr -d '\n')
script=$(packed "$remote")
bounds="bound() {
  $as_root systemctl set-property --runtime $slice CPUWeight=10 $memory $limit \"\$@\" &&
  $as_root systemctl set-property --runtime user-\$(id -u $user).slice CPUWeight=10 $containers $limit_containers \"\$@\"
}"
# Named processors leave whole cores to the services. A measurement chooses its own, so it gets as much time as a quota,
# and the memory that its jobs are given, but not where a worker is on the machine.
ordinary="bound AllowedCPUs=$processors CPUQuota=$([ -n "$processors" ] || echo "$quota")"
# It holds from when the measurement has the machine to itself until it ends. A run that comes to wait meanwhile leaves it.
if [ $lock = -x ]; then
  before="$as_root rm -f $tmp/sv/$name/alone; { until [ -e $tmp/sv/$name/alone ]; do sleep 1; done; bound AllowedCPUs= CPUQuota=$quota $(case $host in reference | arm64) ;; *) echo MemoryHigh=45% MemoryMax=50% ;; esac); } & lift=\$!"
  after="kill \$lift 2>/dev/null; $ordinary"
else
  before="{ [ -e $tmp/sentinel-verify.lock ] && ! (flock -n -s 9) 9<$tmp/sentinel-verify.lock; } || $ordinary || exit 90"
  after=:
fi
# It looks only while the run writes. Loop devices are left out: what goes through one arrives at the disk under the same name.
watcher='watched=;'
if [ -n "$watch" ]; then
  watcher=$(cat <<'WATCH'
import os, subprocess, sys, time
unit, bound, limited = sys.argv[1], float(sys.argv[3]), sys.argv[4] != "0"
groups = ["/sys/fs/cgroup/sentinelverify.slice/" + unit, "/sys/fs/cgroup/user.slice/user-%s.slice" % sys.argv[2]]

def bytes_of(groups):
    total = 0
    for group in groups:
        try:
            for line in open(group + "/io.stat"):
                device, *values = line.split()
                if not device.startswith("7:"):
                    total += sum(int(v[7:]) for v in values if v.startswith("wbytes="))
        except OSError:
            pass
    return total

written = lambda: bytes_of(groups)
all_written = lambda: bytes_of(["/sys/fs/cgroup"])

running = lambda: os.path.isdir(groups[0])
patience = time.monotonic() + 60
while not running() and time.monotonic() < patience:
    time.sleep(0.2)
path = "/var/lib/sentinel-verify.watch.%d" % os.getpid()
file = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
os.unlink(path)
worst, longest, seen, ended, who = 0, 0, 0, False, ""
while running() and not ended:
    before = written()
    time.sleep(1)
    if written() - before < 1e6:
        continue
    before, before_all, begin, waits = written(), all_written(), time.monotonic(), []
    while time.monotonic() - begin < 10 and running():
        start = time.monotonic()
        os.pwrite(file, b"x" * 4096, 0)
        os.fdatasync(file)
        waits.append((time.monotonic() - start) * 1000)
        time.sleep(0.02)
    # The numbers of the run go with it.
    if not waits or not running():
        break
    waits.sort()
    p99, ours = waits[int(len(waits) * 0.99)], written() - before
    others = max(0, all_written() - before_all - ours)
    if p99 >= worst:
        who = "the tests wrote %.0f MB and everything else %.0f" % (ours / 1e6, others / 1e6)
    seen, worst, longest = seen + len(waits), max(worst, p99), max(longest, waits[-1])
    # With a limit of their own, tests that write less than the rest of the machine are not what holds it up. Without one,
    # on a machine of your own, they give way in any case.
    if p99 > bound and ours > 20e6 and (ours > others or not limited) and running():
        ended = True
        print("on-host: this run was ENDED BY THE WATCHER: 1 of 100 fsyncs on the disk of the machine took over %.0f ms (at most %.0f) "
              "within 10 s, in which %s" % (p99, waits[-1], who), flush=True)
        subprocess.run(["systemctl", "stop", unit])
if seen and not ended:
    print("on-host: beside this run an fsync on the disk of the machine took at most %.0f ms, 99 of 100 within 10 s at most %.0f, "
          "in which %s" % (longest, worst, who))
WATCH
)
  watcher="$as_root systemd-run -q --pipe --wait --collect --unit=sentinel-verify.watch.$name --description=sentinel-verify.watch.$name \
    python3 -c \"\$(echo $(packed "$watcher") | base64 -d | gunzip)\" $unit \$(id -u $user) $watch ${own:-0} </dev/null >&2 4<&- & watched=\$!;"
fi
# Where the kernel restarts the machine when a process waits for too long, somebody has to end the wait before that: what tests write
# with direct I/O queues at the limit without a bound.
guard=:
if [ -n "$own" ]; then
  guard="[ \"\$(cat /proc/sys/kernel/hung_task_panic 2>/dev/null || echo 0)\" = 0 ] || { $as_root systemctl -q stop sentinel-verify.guard.$name 2>/dev/null; $as_root systemd-run -q --collect --unit=sentinel-verify.guard.$name --description=sentinel-verify.guard.$name -p TimeoutStopSec=90 -p OOMScoreAdjust=-900 \
    python3 -c \"\$(echo $(packed "$(cat scripts/verify/guard-writes.py)") | base64 -d | gunzip)\" $disk $slice/$unit $slice user-\$(id -u $user).slice; } || exit 90"
fi
run_on_host() {
  git bundle create -q "$work/bundle" "$ref" "$@"
  # Two that start at once both find no unit, so the first also holds a lock.
  on_host "$ready || exit 90; one=$tmp/sentinel-verify.name.$name; [ -e \$one ] || (umask 0; : >\$one); exec 4<\$one || exit 92; \
    if ! flock -n 4 || systemctl -q is-active $unit; then echo '$name is still running a command: use another name, or end it with -k $name' >&2; exit 75; fi; \
    $bounds; $before; $guard; $watcher \
    $as_root systemd-run -q --pipe --wait --collect --unit=$unit --description=$unit --slice=$slice \
    -p User=$user -p Delegate=yes -p DelegateSubgroup=command -p 'TemporaryFileSystem=/dev/shm:mode=1777 /tmp:mode=1777' -p WorkingDirectory=/var/tmp $place \
    -p Nice=19 -p CPUWeight=10 -p IOSchedulingClass=idle -p MemoryHigh=35% -p MemoryMax=40% -p TasksMax=16384 -p LimitNOFILE=65536 -p IgnoreSIGPIPE=no -p RuntimeMaxSec=12h -p TimeoutStopSec=5 \
    -p 'ExecStopPost=-/bin/bash /var/tmp/sv/$name/clean-up /var/tmp/sv/$name' \
    /bin/bash -c 'eval \"\$(printf %s $script | base64 -d | gunzip)\"' on-host $name $lock $force ${SENTINEL_VERIFY_MAX:-5400} $plain '$runs' $encoded $ref $snapshot $(printf %s "$tested" | base64 | tr -d '\n') '$room' '$own'; code=\$?; \
    if [ \$code = 0 ] && { systemctl -q is-active $unit || [ \"\$(cat $tmp/sv/$name/code)\" != '$ref 0' ]; }; then \
      echo 'on-host: the wait for $name ended without its result, so this is no success' >&2; code=94; fi; \
    $after; wait \$watched; flock -u 4; exit \$code" <"$work/bundle"
}
# What the host has already stays here.
sent=refs/verify-sent/$host code=0
mapfile -t known < <(git for-each-ref --format='^%(objectname)' "$sent/" | grep -v "$snapshot")
run_on_host "${known[@]}" || code=$?
if [ $code = 93 ]; then
  git for-each-ref --format='delete %(refname)' "$sent/" | git update-ref --stdin
  code=0
  run_on_host || code=$?
fi
case $code in 75 | 9[0-4] | 255) ;; *) git update-ref "$sent/$name" "$snapshot" ;; esac
exit $code
