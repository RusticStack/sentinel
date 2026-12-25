#!/usr/bin/env bash
# Caches are dropped before each clone and modes are shuffled per round: the first mode to read the source would warm it.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lock.sh"
bench_shared_lock "$@"
bench_idle_check
. "$(dirname "${BASH_SOURCE[0]}")/stamp.sh"
stamp_init || exit 1
shuffle_init
echo "shuffle seed $SHUF_SEED" >&2
STAMP_SED="$(stamp_sed)"
PROBE="${PROBE:-/root/sentinel-probes}"
OUT="${OUT:-/root/f07-storage.jsonl}"
# Records are appended. A run never truncates an earlier record file: REPLACE=1 says the old file is meant to go.
if [ -s "$OUT" ] && [ "${REPLACE:-}" != 1 ]; then echo "refusing to append to the non-empty $OUT: pick another OUT, or REPLACE=1 to discard it" >&2; exit 1; fi
[ "${REPLACE:-}" = 1 ] && : > "$OUT"
ROUNDS="${ROUNDS:-3}"
JOBS="${JOBS:-2000}"; BACKLOG="${BACKLOG:-100000}"; FILES="${FILES:-20000}"; BYTES="${BYTES:-16384}"
# FSLIST names the file systems to measure; the loop-mounted ones need their images (a smoke run measures ext4 only,
# on the plain directory EXT4).
FSLIST="${FSLIST:-ext4 xfs btrfs}"
# Loop-mounted fixtures and scratch live under /var/tmp on a shared host: away from /root, /srv and /mnt.
F07_HOME="${F07_HOME:-/var/tmp/f07}"
XFS_IMG="${XFS_IMG:-$F07_HOME/xfs.img}"
BTRFS_IMG="${BTRFS_IMG:-$F07_HOME/btrfs.img}"
XFS_MNT="${XFS_MNT:-$F07_HOME/mnt-xfs}"
BTRFS_MNT="${BTRFS_MNT:-$F07_HOME/mnt-btrfs}"
case " $FSLIST " in *" xfs "*|*" btrfs "*)
  mkdir -p "$F07_HOME"
  for fs in xfs btrfs; do
    case " $FSLIST " in *" $fs "*)
      img=$XFS_IMG; mnt=$XFS_MNT
      [ "$fs" = btrfs ] && img=$BTRFS_IMG && mnt=$BTRFS_MNT
      mkdir -p "$mnt"
      if ! mountpoint -q "$mnt"; then
        [ -f "$img" ] || { truncate -s 8G "$img" && mkfs.$fs -f "$img" >/dev/null 2>&1; }
        mount -o loop "$img" "$mnt" || exit 1
      fi
    ;; esac
  done
  df -T /root "$XFS_MNT" "$BTRFS_MNT" 2>/dev/null | tail -3 ;;
esac
declare -A FS=([ext4]="${EXT4:-$F07_HOME/ext4}" [xfs]="$XFS_MNT/f07" [btrfs]="$BTRFS_MNT/f07")
drop_caches() { sync; if echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; then echo true; else echo false; fi; }

for fs in $FSLIST; do
  base="${FS[$fs]}"; rm -rf "$base"; mkdir -p "$base"
  for sync in full normal; do
    $PROBE sqlite --path "$base/dispatch.sqlite" --synchronous "$sync" --jobs "$JOBS" --backlog "$BACKLOG" \
      | sed "s/^{/{\"fs\":\"$fs\",\"shuffle_seed\":\"$SHUF_SEED\",$STAMP_SED,/" >> "$OUT"
  done
  $PROBE generate --dest "$base/src" --files "$FILES" --bytes-per-file "$BYTES" | sed "s/^{/{\"fs\":\"$fs\",\"shuffle_seed\":\"$SHUF_SEED\",$STAMP_SED,/" >> "$OUT"
  for round in $(seq 1 "$ROUNDS"); do
    position=0
    for mode in $(printf '%s\n' reflink copy fs-copy | shuffle_lines "$SHUF_SEED/$fs/$round"); do
      position=$((position + 1))
      rm -rf "$base/dst-$mode"
      dropped=$(drop_caches)
      $PROBE clone --source "$base/src" --dest "$base/dst-$mode" --mode "$mode" --verify-read 2>"$base/err-$mode.txt" \
        | sed "s/^{/{\"fs\":\"$fs\",\"shuffle_seed\":\"$SHUF_SEED\",$STAMP_SED,\"round\":$round,\"position\":$position,\"caches_dropped\":$dropped,/" >> "$OUT" \
        || echo "{\"fs\":\"$fs\",\"shuffle_seed\":\"$SHUF_SEED\",$STAMP_BODY,\"round\":$round,\"position\":$position,\"probe\":\"clone/1\",\"mode\":\"$mode\",\"error\":\"$(head -c 120 "$base/err-$mode.txt" | tr -d '\n"\\')\"}" >> "$OUT"
      sync
    done
  done
  du -sm "$base"/dst-* 2>/dev/null | tr '\n' ' '; echo " ($fs apparent du after clones)"
done
echo "records: $(wc -l < "$OUT")"
