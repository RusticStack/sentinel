#!/bin/bash
# As root of a user namespace, in mount, network and process namespaces of its own: box-in.sh WORK KEPT COMMAND...
set -euo pipefail
work=$1 kept=$2 root=$1/root; shift 2
for ((n = 0; ; n++)); do
  [ ! -e "$work/connected" ] || break
  [ $n -lt 1200 ] || { echo "windows-image: FAILED: there is no network"; exit 1; }
  sleep 0.05
done
mount --make-rprivate /
mount -t tmpfs -o size=1G,mode=1777 tmpfs "$root/tmp"
mount -t proc proc "$root/proc"
mount -t tmpfs -o mode=755 tmpfs "$root/dev"
mkdir -p "$root/dev/net" "$root/dev/shm" "$root/w" "$root/kept"
for device in null zero full random urandom tty kvm net/tun; do
  : >"$root/dev/$device"
  mount --bind "/dev/$device" "$root/dev/$device"
done
ln -s /proc/self/fd "$root/dev/fd"
mount --bind "$work" "$root/w"
mount --bind "$kept" "$root/kept"
echo 1 >/proc/sys/net/ipv4/ip_forward
echo "nameserver 192.0.2.53" >"$root/tmp/resolv.conf"
mount --bind "$root/tmp/resolv.conf" "$root/etc/resolv.conf"
ip link set lo up
exec chroot "$root" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp "$@"
