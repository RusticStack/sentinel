#!/bin/bash
# In the box: makes /w/disk.raw, an installed Windows with the agent, and says on its last line "built MINUTES", how long the
# licence lasts. Everything fetched is checked, and what may be kept is kept in /kept.
#   WINDOWS                       the installation medium
#   WINDOWS_URL, WINDOWS_SHA256   where it comes from, unless it is there
#   BUILD_TOOLS                   1 for Microsoft's Build Tools
#   RUST                          a version of Rust, or nothing
#   MORE                          1 when /w/more.ps1 is the operator's own addition
set -euo pipefail
cd /w
say() { echo "windows-image: $*"; }
fail() { say "FAILED: $*"; exit 1; }
trap 'say "FAILED in line $LINENO"' ERR

# What jobs are refused, from here on: the addresses of this machine and what is beside it. nft succeeds with no rules when it
# may not read them; it loads all or nothing, so the last table stands for the rest.
rules=$(cat network.nft)
printf '%s\n' "$rules" | nft -f - || fail "nft refused the rules of the network"
nft list table ip6 sentinel_vm6 >/dev/null || fail "nft did not read the rules of the network"

# One that stands still for a minute is tried again from where it was. Every piece is on the disk before the next: what waits
# there makes others wait.
got() { # FILE URL
  local left=6 ended
  : >"$1"
  while ((left--)); do
    ended=0
    curl -sSfL --connect-timeout 30 --speed-limit 10000 --speed-time 60 -C "$(stat -c %s "$1")" "$2" |
      dd of="$1" bs=4M iflag=fullblock oflag=append,dsync conv=notrunc status=none || ended=${PIPESTATUS[0]}${PIPESTATUS[1]}
    [ "$ended" != 0 ] || return 0
    # Its server cannot begin in the middle.
    [ "$ended" != 330 ] || : >"$1"
    sleep 5
  done
  return 1
}
fetch() { # NAME SHA256 URL
  if ! echo "$2  /kept/$1" | sha256sum -c --status 2>/dev/null; then
    say "fetching $1"
    got "/kept/.$1" "$3"
    echo "$2  /kept/.$1" | sha256sum -c --status || { rm -f "/kept/.$1"; fail "$1 is not the file it was"; }
    mv "/kept/.$1" "/kept/$1"
  fi
}
if [ -n "${WINDOWS_URL:-}" ]; then fetch "$(basename "$WINDOWS")" "$WINDOWS_SHA256" "$WINDOWS_URL"; fi
fetch virtio-win.iso 303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d \
  https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win-0.1.302.iso
fetch display.zip 9238068c6288e05445381e7bfb111d71e1a554d44f5f9293d5156d181c83c066 \
  https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/download/26.12.3/VirtualDisplayDriver-x64.Driver.Only.zip
fetch pwsh.zip 8f4c3878c8da9a5a599c23294fd585ab3c4269a4ec140cf18b7904cdca132a48 \
  https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/PowerShell-7.7.1-win-x64.zip

say "the installation medium"
7z x -bso0 -bsp0 -y "$WINDOWS" -oiso
chmod -R u+w iso
for driver in viostor NetKVM viorng Balloon; do
  7z x -bso0 -bsp0 -y /kept/virtio-win.iso -ovirtio "$driver/2k25/amd64/*"
  mkdir -p add/drv
  mv "virtio/$driver/2k25/amd64" "add/drv/$driver"
done
# The one with a desktop.
index=$(wiminfo iso/sources/install.wim | awk '/^Index:/ { i = $2 } /^Edition ID:/ { e = $3 }
  /^Installation Type:/ { if (e ~ /^ServerStandard(Eval)?$/ && NF == 3 && $3 == "Server") print i }')
[[ $index =~ ^[0-9]+$ ]] || fail "the medium holds no Windows Server Standard with a desktop"
password() { echo "A1!$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9)"; }
job=$(password)
mkdir -p med/sentinel /tmp/ssh
ssh-keygen -q -t ed25519 -N '' -f /tmp/ssh/key
crlf() { sed 's/\r$//; s/$/\r/' "$1"; }
sed "s/@INDEX@/$index/" s/pe.cmd | crlf - >add/pe.cmd
crlf s/disk.txt >add/disk.txt
crlf s/winpeshl.ini >add/winpeshl.ini
sed "s/@ADMINPW@/$(password)/; s/@JOBPW@/$job/" s/unattend.xml >med/sentinel/unattend.xml
crlf s/SetupComplete.cmd >med/sentinel/SetupComplete.cmd
cp s/setup.ps1 s/flush.ps1 /tmp/ssh/key.pub sentinel-agent.exe med/sentinel/
echo "$job" >med/sentinel/job.pw
mv iso/sources/boot.wim boot.wim
wimextract boot.wim 2 /Windows/System32/config/SYSTEM --dest-dir=add --no-acls >/dev/null
chmod u+w add/SYSTEM
python3 -I s/hive.py add/SYSTEM 'cmd.exe /c X:\pe.cmd'
printf 'add /w/add/%s %s\n' SYSTEM /Windows/System32/config/SYSTEM winpeshl.ini /Windows/System32/winpeshl.ini \
  pe.cmd /pe.cmd disk.txt /disk.txt drv /drv | wimupdate boot.wim 2 >/dev/null
wimsplit iso/sources/install.wim med/install.swm 3800 >/dev/null
rm iso/sources/install.wim
python3 -I s/bcd.py iso/efi/microsoft/boot/bcd
truncate -s 10G media.img
sgdisk -n1:2048:0 -t1:0700 media.img >/dev/null
mkfs.fat -F32 -n SENTINEL --offset 2048 media.img $((10 * 1024 * 1024 - 2048)) >/dev/null
medium=(-i media.img@@1048576)
mmd "${medium[@]}" ::/sources
mcopy "${medium[@]}" -s iso/efi iso/boot iso/bootmgr.efi med/sentinel ::/
mcopy "${medium[@]}" boot.wim med/install*.swm ::/sources/
rm -rf iso virtio boot.wim med add

ip tuntap add dev vmtap mode tap
ip addr add 10.211.0.1/30 dev vmtap
ip link set vmtap up
# Nothing listens there, so an answer comes at once unless a filter of the machine keeps it from this account.
ended=0
timeout 3 bash -c ': </dev/tcp/10.211.0.1/1' 2>/dev/null || ended=$?
[ $ended != 124 ] || fail "a filter keeps the worker's account from 10.211.0.0/30, the network of its own Windows machines; see IPAddressAllow in docs/windows-jobs.md"
machine=
end() { # SECONDS: the machine shuts itself down
  local since=$SECONDS
  while kill -0 "$machine" 2>/dev/null; do
    [ $((SECONDS - since)) -lt "$1" ] || { kill "$machine"; fail "the machine did not shut down"; }
    sleep 1
  done
  wait "$machine" || true
}
start() { # DISK [SECOND]
  local disks=("path=$1,image_type=raw,num_queues=1")
  # Far from the others: it would move the network card, and Windows takes one in another slot for a new one, without address.
  [ $# = 1 ] || disks+=("path=$2,image_type=raw,num_queues=1,pci_device_id=20")
  rm -f api
  ./cloud-hypervisor --firmware CLOUDHV.fd --cpus boot=4,kvm_hyperv=on,nested=off --memory size=6G --console off \
    --serial "file=console" --rng src=/dev/urandom --net tap=vmtap,mac=06:00:0a:d3:00:02 --disk "${disks[@]}" \
    --api-socket api >monitor 2>&1 &
  machine=$!
}
options=(-i /tmp/ssh/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
  -o ConnectTimeout=3
  # Windows is silent for minutes while it installs its updates.
  -o ServerAliveInterval=5 -o ServerAliveCountMax=120)
# When it started, in seconds.
# shellcheck disable=SC2016
started='$t = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; Write-Host -NoNewline ([DateTimeOffset]$t).ToUnixTimeSeconds()'
# Whatever does not end in the machine ends here.
there() { timeout 7200 ssh "${options[@]}" Administrator@10.211.0.2 "$@"; }
bring() { scp -q -r "${options[@]}" "$@" Administrator@10.211.0.2:C:/sentinel/; }
answers() { # SECONDS
  local since=$SECONDS
  until there hostname >/dev/null 2>&1; do
    kill -0 "$machine" 2>/dev/null || { tail -c 2000 monitor; fail "the machine ended"; }
    [ $((SECONDS - since)) -lt "$1" ] || fail "the machine does not answer"
    sleep 1
  done
}
# A script of ours, which says at its end that it got there.
script() { # NAME ARGUMENT...
  local name=$1; shift
  bring "s/$name.ps1"
  there "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\sentinel\\$name.ps1 $*; exit \$LASTEXITCODE" | tr -d '\r' | tee said || true
  grep -q " done$" said || fail "$name.ps1 broke off, see above"
}
off() { there 'Stop-Computer -Force' || true; end 300; }
# One that finishes its updates goes on answering for a while after it was told to start again.
again() { # SECONDS
  local since=$SECONDS before now
  before=$(there "$started")
  there 'Restart-Computer -Force' || true
  until now=$(there "$started" 2>/dev/null) && [ "${now:-0}" -gt $((before + 5)) ]; do
    kill -0 "$machine" 2>/dev/null || { tail -c 2000 monitor; fail "the machine ended"; }
    [ $((SECONDS - since)) -lt "$1" ] || fail "the machine does not start again"
    sleep 3
  done
}
# Windows goes on installing itself after a start, but begins only within the first minute, and some of that ends only with
# another start.
settled() {
  local n ended
  for n in 1 2 3 4 5 6; do
    ended=0
    # shellcheck disable=SC2016
    there '$until = (Get-Date).AddMinutes(45); $cbs = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"; $quiet = 0; while ((Get-Date) -lt $until) { $s = Get-Service TrustedInstaller; if ($s.Status -ne "Stopped" -or (Get-Process TiWorker, OOBEFodSetup -ErrorAction Ignore)) { $quiet = 0 } elseif ((++$quiet) -gt 25) { if ((Test-Path "$cbs\RebootPending") -or (Test-Path "$cbs\PackagesPending")) { exit 3 }; if ($s.StartType -eq "Manual") { exit 0 } }; Start-Sleep 3 }; exit 1' || ended=$?
    case $ended in
      0) return 0 ;;
      3) again 2400 ;;
      # From ssh itself: after some updates Windows starts once more on its own.
      255) sleep 20; answers 2400 ;;
      *) break ;;
    esac
  done
  fail "Windows does not come to rest"
}

say "installing Windows"
truncate -s 60G disk.raw
start disk.raw media.img
end 1800
mtype "${medium[@]}" ::/log.txt | tr -d '\r' >log
grep -q '^PE done' log || { tail -n 40 log; fail "Windows was not installed"; }
start disk.raw
since=$SECONDS
# shellcheck disable=SC2016
until there 'Get-Content C:\sentinel\setup.log -ErrorAction Ignore' 2>/dev/null | tr -d '\r' >log && grep -q ' done$' log; do
  kill -0 "$machine" || fail "the machine ended"
  [ $((SECONDS - since)) -lt 2400 ] || { cat log; fail "Windows did not set itself up"; }
  sleep 3
done
# It starts once more by itself.
sleep 20
answers 600
settled

say "the display"
mkdir vdd
7z x -bso0 -bsp0 -y /kept/display.zip -ovdd
bring vdd
script display
off
disks=(disk.raw)
if [ "$BUILD_TOOLS" = 1 ]; then
  [ -e /kept/build-tools.raw ] || truncate -s 40G /kept/build-tools.raw
  disks+=(/kept/build-tools.raw)
fi
start "${disks[@]}"
answers 600
sleep 60
script screen
grep -q '1920x1080' said || { cat said; fail "the display is not there after a start"; }

say "PowerShell 7"
bring /kept/pwsh.zip
script pwsh
if [ "$BUILD_TOOLS" = 1 ]; then
  say "the Build Tools"
  got vs_BuildTools.exe https://aka.ms/vs/17/release/vs_BuildTools.exe
  bring vs_BuildTools.exe
  script tools
fi
if [ -n "$RUST" ]; then
  say "Rust $RUST"
  python3 -I s/rust.py "$RUST" /kept/rust
  bring /kept/rust
  script rust "$RUST"
fi
if [ "$MORE" = 1 ]; then
  say "the operator's additions"
  bring more.ps1
  there 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\sentinel\more.ps1; exit $LASTEXITCODE' || fail "the additions ended with $?"
fi
settled
off

say "closing the image"
start disk.raw
answers 600
script finish
minutes=$(sed -n 's/^licence 1 \([0-9]*\) .*/\1/p' said)
[ -n "$minutes" ] || fail "this Windows is not licensed: $(grep '^licence' said)"
end 300
# What the finished image lets in.
start disk.raw
since=$SECONDS
until nc -z -w 1 10.211.0.2 1024; do
  kill -0 "$machine" && [ $((SECONDS - since)) -lt 300 ] || fail "the agent does not answer"
  sleep 1
done
sleep 15
for port in 22 135 445 3389 5985; do
  ! nc -z -w 3 10.211.0.2 "$port" || fail "port $port still answers"
done
# Every machine starts from this disk: Windows has to have written it out.
curl -sSf --unix-socket api -X PUT http://localhost/api/v1/vm.power-button
end 300
fallocate --dig-holes disk.raw
sync -d disk.raw
echo "built $minutes"
