# Backup and restore

A controller's state is its data directory: the metadata database, the object and manifest trees, attempt logs, and a handful of files of its own. A **backup** is a consistent copy of all of it — except the master key — taken while the controller runs; a **restore** rebuilds a data directory from one, on the same host or a replacement.

## What a backup holds

```text
<dir>/objects/…              committed objects, content-addressed, shared by every backup
<dir>/manifests/…            manifest versions, immutable, shared
<dir>/logs/…                 attempt logs, mirrored incrementally, shared
<dir>/<id>/metadata.sqlite   the database at one instant
<dir>/<id>/config/…          controller.crt/.key, github-app.json, github-webhook.json,
                             github-sign-in.json, runner-classes.json, source-destinations.json,
                             tailcat-allow, tailcat/
<dir>/<id>/backup.json       format sentinel.backup/1: schema, counts, checksums, key ids,
                             started_ms and took_ms
```

The empty `tailcat-allow.lock` beside `tailcat-allow` serializes edits of that file; it holds no data, is not backed up and is recreated on first use.

`<id>` is the UTC time the backup started (`20260928T170000Z`), so ids sort by age. Objects and manifests are stored once however many backups name them, so a backup after the first copies only what is new — and every object is **rehashed while it is copied**: a file that no longer matches its digest is reported and not stored, so a backup never preserves rot. A copy an earlier backup left is **reused only after it is rehashed** against the digest the snapshot names (a matching length alone proves nothing): one that rotted in place is replaced from the data directory and counted (`objects.recopied`, `manifests.recopied` in `backup.json`, `objects_recopied` in the report). The cost is one read of the shared store per backup, in exchange for no backup naming a rotted file. A manifest version that does not match its digest at the source fails the backup with `corrupt`, since a backup cannot stand in for it. The controller's own files (`controller.key` and `controller.crt` decide whether workers reconnect) are checksummed too: `backup.json`'s `config_blake3` maps each to its BLAKE3, so rot in a backup's copy is caught by `verify` and refused by `restore` instead of surfacing as workers that will not reconnect.

**Consistency.** The database is copied with `VACUUM INTO` on a connection of its own — one read transaction in WAL mode, so the copy is the database at one instant while the writer keeps committing. The backup holds the object store's maintenance lock while it takes that snapshot and copies the files that have no pin mechanism (manifest versions and logs). Before releasing the lock it pins every local object the snapshot names; reclamation and the replicator's eviction skip pinned objects, so the long rehash and object-copy pass no longer stalls unrelated storage maintenance. Objects a backup's snapshot knows are therefore always in the backup — or, for objects already evicted to the external copy ([s3](s3.md)), recorded as `remote_only`.

Logs are mirrored as they are when copied: a live attempt's log is copied as far as it has come and refreshed by the next backup; a restore brings back the logs of every attempt its snapshot keeps. A log's index is copied before its segments, so the copy holds every segment its index names, and a segment that background compression replaces during the backup is copied in its compressed form.

## The master key

Sealed values — secret values, second-factor seeds, source credentials — are useless without `<data_dir>/master.key` ([sealed storage](sealed-storage.md)). **A backup never contains the key**: a backup that carried both would be one theft away from every secret. Instead `backup.json` records the key ids the sealed values were sealed under (`key.key_ids`), and a restore refuses to finish without a key file that opens them.

Keep the key separately, the moment it is created or rotated:

1. Copy `master.key` to offline or separately-controlled storage (a password manager's file store, a hardware-backed secret store, an encrypted USB key in a safe) — never next to the backups, never in the same cloud account.
2. After `admin key rotate --backup FILE`, keep the new file as well; the old key ids stay needed until `admin key reseal --retire` has moved every sealed value to the new key and a backup has been taken since.
3. A key file lists its ids; a backup's `key_ids` must be a subset. `sentinel admin backup list` shows them.

Losing the key loses the sealed values — the rest of the deployment restores without it, but secrets must be written again, second factors re-enrolled and source credentials re-bound.

## Taking backups

Online, on a schedule ([configuration](configuration.md)):

```toml
[backup]
dir = "/mnt/backup/sentinel"   # absolute, outside the data directory — another disk or a mounted volume
interval_secs = 3000           # 300 .. 604800, default 3000 (50 min): interval + a backup's duration is the recovery point
keep = 24                      # newest kept, 1 .. 1000, default 24
```

A starting scheduler reads the newest backup's start time from the target and waits only what is left of its interval: a controller restarted often does not take one per restart, and one restarted more often than the interval does not postpone backups for ever. With no backup in the target, or none that can be read, the first runs at once; a newest backup dated in the future (clock skew) delays the next by one interval at most. A failed one is recorded and retried at the next interval, never stopping the controller. Intervals are counted from the **start** of a backup, so a backup's own duration does not lengthen the gap between two snapshots; one that outlasts the interval is followed at once by the next. `POST /admin/backups` takes one now (`409 conflict` while one runs), `GET /admin/backups` lists them with the scheduler's state, and **Platform → Storage → Backups** shows both and has a *Back up now* button ([API](api.md)).

A backup is staged in `DIR/.<id>.partial` and renamed to `DIR/<id>` only after its `backup.json` is durable, so an interrupted one is never listed. The next backup removes every staging directory an interruption left (`partials_removed` in its report). An object the database names but the data directory lost is recorded in `backup.json`'s `objects.missing` and skipped, like one that fails its digest (`objects.corrupt`). The backup still completes, and `admin backup create` exits 2 so it is noticed; a scheduled one raises the readiness code `backup_incomplete` and the gauge `sentinel_backup_last_objects_lost` ([monitoring](monitoring.md)) until a backup without losses replaces it ([failure drills](resilience.md)). Such a backup is not rejected at restore time either: the objects it recorded as lost are skipped, everything else comes back, and recovery names the loss (see [Restoring](#restoring)).

The backup directory and everything in it are created owner-only (directories 0700, files 0600, from the first byte, so a key is never readable between its copy and a chmod), and a restore creates its data directory the same way. A directory that already exists keeps its mode: `admin backup create` and `admin restore` print a warning and report `target_open_to_others` / `data_dir_open_to_others` when group or other accounts can open it, and the scheduler's status carries `target_open_to_others`.

Offline, beside a stopped controller: `sentinel admin backup create --data-dir DATA --to DIR`. Pruning keeps the newest `keep` and removes every shared object, manifest and log file no kept backup names: `sentinel admin backup prune --dir DIR --keep N`.

**Writers are serialized.** `create` copies new shared files before its backup directory exists, so a `prune` from another process (the host-local tool beside the running scheduler) would find them named by no kept backup. Both take an exclusive advisory lock on `DIR/.lock` — `create` from before its first copy until its directory is in place, `prune` for its whole run — and wait for each other. A file system that answers `Unsupported` for advisory locks runs unlocked on purpose, leaving the host's own coordination as the only protection between `create` and `prune`; turning that answer into an error would make backups impossible there.

**Durability of the copies.** Every shared file is copied through a temporary file and atomically renamed. On Linux the object copies are made durable together, with one `syncfs` of the file system that holds `objects/` after the last of them, while the smaller manifest, log, config and database copies keep their own file fsyncs. The directories those renames touched are fsynced (once per directory, not per file) before the backup names them and before `backup.json` is written; a restore reaches the same durability point before the database lands, so a power loss after either reports success cannot lose file contents or a directory entry. `syncfs` reports a failed write-back only from Linux 5.8 on; on an older kernel such a failure would pass unnoticed until `backup verify` or the next backup rehashes the copy.

## Verifying

`sentinel admin backup verify --dir DIR [--id ID]` rehashes the snapshot against its recorded BLAKE3, runs SQLite's `PRAGMA integrity_check` on it, rehashes every object and manifest it names and every checksummed controller file (`config/...`); it exits 2 with the missing and corrupt paths when anything is wrong. A snapshot that cannot be read at all is a failed verification (`integrity` says `unreadable`), not a crash, and its rows are not trusted to name further files; a `backup.json` that is not valid, or names another format, is an error. Logs are mirrors and are not checksummed. It is a drill, not a request-path cost: schedule it (weekly, and after any storage incident) and alert on a non-zero exit. The rehash cost at chosen object counts is measured by `crates/sentinel-store/examples/backup-rehash-bench.rs` ([benchmarking](benchmarking.md#backup-rehash-cost)); [`bench/backup-rehash.jsonl`](../bench/backup-rehash.jsonl) holds the warm-cache record.

`sentinel admin backup rpo --dir DIR [--limit-secs 3600]` prints the age of the newest backup and the longest window between kept backups ([Recovery objectives](#recovery-objectives)) and exits 2 when the newest is older than the limit, or there is none: the check to alert on.

## Restoring

On the same host after data loss, or on a replacement host:

```sh
sentinel admin restore --from /mnt/backup/sentinel [--id 20260928T170000Z] \
    --key /secure/master.key --data-dir /var/lib/sentinel
sentinel server --config /etc/sentinel/server.toml
```

The target data directory must hold no database, and no leftover journal of one (`metadata.sqlite-wal` or `-shm`, which SQLite would replay into the restored file). Every object, manifest and checksummed controller file is rehashed as it is copied (a mismatch stops the restore, `Corrupt`); the snapshot's checksum is checked first; with sealed values the key file is parsed and checked against them before anything is written (a missing, unparsable or incomplete key file is refused with the directory untouched); the database lands last, so a half-restored directory is never mistaken for a controller's, and a restore that failed can be run again on the same directory once the cause is fixed (or another backup chosen with `--id`; the newest is the default).

The one thing a restore does not stop for is an object the backup itself recorded in `objects.missing` or `objects.corrupt` and does not hold: it is skipped, listed in the report (`objects_unavailable`) with a warning, and the opened store's recovery names it, exactly as on the controller the backup came from. An object absent from the backup that the backup did not record stops the restore. The command then opens the store as the controller would — migrations for an older backup, object recovery — and reports what it restored and found. Objects evicted to S3 come back through the external copy's read-through once the same `[s3]` section is configured.

Because `controller.key` and `controller.crt` are restored, **workers keep their pinned fingerprint** and reconnect without re-enrollment; API credentials, OAuth clients and sessions issued before the backup keep working. What happened after the backup is lost: runs and their logs since then, and anything else written since. Workers reconnect and reconcile against the restored controller ([reconciliation](reconciliation.md)).

## Recovery objectives

The objectives are **RPO at most 1 hour** and **RTO at most 15 minutes for 100 GiB**.

**Recovery point, and how it is stated.** A backup holds the database as it was when the backup *started*, but becomes the newest one only when it is listed, `took_ms` later. A loss just before that moment rolls back to the previous backup, so the worst loss between two backups is `started(next) + took(next) - started(previous)`: the interval plus the duration of the later backup. A failed backup adds a whole interval. `[backup] interval_secs` therefore has to leave room for the duration inside the objective, and its default of 3000 s leaves 10 minutes. Set it to `3600 - (the slowest took_ms you see) - a margin`, never to 3600. `admin backup list` prints each backup's `started_ms` and `took_ms`, and `admin backup rpo` computes both numbers from them: `age_secs` (what a loss now would cost) and `worst_window_secs` (the worst over the kept backups); alert when `age_secs` passes the objective.

| Objective | Value | What sets it |
|---|---|---|
| **Recovery point** (RPO), metadata | interval + `took_ms`; under 1 h at the default | `[backup] interval_secs`; the database changes every commit |
| RPO, artifacts and uploads | the same, or seconds with `[s3]` | the backup interval, or the external copy's backlog (seconds to minutes when healthy; [s3](s3.md)) |
| RPO, logs | the same | the backup interval (finished logs also reach S3 once settled, when configured) |
| **Recovery time** (RTO) | at most 15 min for 100 GiB | copying the backup back plus opening the store; it scales with bytes, not with rows |

**Recovery time, and how it is measured.** A restore is an I/O-bound copy that rehashes as it goes, so the time is bytes over the backup volume's read rate and the data volume's write rate, **plus the recovery scan**: opening the restored store as a controller does rehashes every committed object (`objects.recover`), a second full read of the data. Object copies in a backup and a restore run in bounded batches with at most four workers; every file is rehashed byte for byte, and all of them are durable before completion. Both copy and recovery scale with bytes. The drill (`backup_drill.rs`, below) builds a deployment, takes a full and an incremental backup, verifies, restores into a second directory and opens it, printing `restore_s_per_gib` and the 100 GiB extrapolation (`rto_100gib_extrapolated_s`). The objective holds on a deployment when that extrapolation, measured **on that deployment's own disks with a cold cache and without competing load**, is below 900 s. The drill sizes itself with `SENTINEL_DRILL_BIG` (the number of 1 MiB objects, 2048 by default; 102400 is the objective's size and needs about three times that in free disk: the data, the backup and the restore).

Measured on the verification VPS (12 vCPU AMD EPYC 9645, ext4 on a virtio disk), `crates/sentinel-store/tests/backup_drill.rs`, release build; see the stamped ABBA comparison in [`bench/r04-backup-drill.jsonl`](../bench/r04-backup-drill.jsonl). The deployment held 20,000 runs of metadata, 3,048 objects (2,052 MiB) and 200 finished logs. Two baseline runs (`b0f20c2`, before the pin/streaming change) alternated with two optimized runs (`6f8ab82`):

| Measurement | Baseline | Optimized |
|---|---:|---:|
| Full backup wall time | 10.181 / 11.582 s | 10.518 / 11.528 s |
| Maintenance blocked during full backup | 10.180 / 11.582 s | 1.261 / 1.386 s |
| Incremental backup wall time | 531 / 542 ms | 546 / 633 ms |
| Maintenance blocked during incremental backup | 531 / 542 ms | 101 / 149 ms |
| Prune one generation | 23 / 40 ms | 22 / 23 ms |
| Restore extrapolated to 100 GiB | 588 / 667 s | 542 / 618 s |

Streaming and pinning do not make the small drill's copy faster; that pass is still I/O-bound. They cut the time unrelated maintenance is excluded from the object store by about **8× on a full backup** and **4× on an incremental backup**, while pruning no longer materializes every object row. Restore extrapolates below the 900 s objective on this 2 GiB dataset, but the cache was warm and the dataset is far below the objective size, so it does not confirm R04.

**The objective-size measurement failed before parallel copying, and passes after it.** The first 2026-12-07 drill at `1f48cbf` on `kvm-host` (AMD Ryzen 9 7900, ext4/NVMe) built 100.04 GiB in 103,400 objects, 20,000 runs and 200 logs. Its full backup took 1,208.806 s, the no-change incremental 72.646 s, verification 72.353 s, restore copying 1,285.481 s and open/recovery 91.200 s: RTO 1,376.681 s (22.9 min), against the 900 s objective. The serial copy was the cost, so object copying went bounded-parallel (at most four workers in batches of 4,096 rows) with one `syncfs` per batch instead of a sync per file (one for the whole copy since; not measured again at this size).

The re-run at `db1cbcb` on the same host and dataset shape: full backup 101.344 s, no-change incremental 34.610 s, verification 92.898 s, restore copying 109.497 s and open/recovery 91.362 s — **RTO 200.859 s (3.3 min), inside the 900 s objective with a 4.5× margin**. Restore copying is 11.7× the serial figure and the full backup 11.9×, but not all of that is the parallel copy: the drill also wrote its objects differently in the two runs (one at a time, then eight at once), and it does not drop the page cache, on a host whose 125 GiB of memory holds the 100 GiB dataset. A restore from a cold disk is therefore not what these figures show; the largest remaining RTO cost is the recovery scan's own rehash (91.362 s of the 200.859), a second full read of the data. The no-change incremental backup leaves the default 3,000 s interval plus duration inside the one-hour RPO. Both records are in [`bench/r04-backup-drill.jsonl`](../bench/r04-backup-drill.jsonl) with their build, host and pressure stamps.

## Tests

- `crates/sentinel-store/tests/backup.rs`: an online backup taken while 200 writes land verifies and restores byte for byte — objects rehashed, the manifest, a finished log, the controller's files — with the key refused when absent or wrong and checked when right; a second backup copies nothing it holds; the restored directory opens, recovers with nothing missing and reads the object and the log. Verification catches a flipped byte in an object (and a restore refuses it), a deleted object and a tampered snapshot. A backup waits for the maintenance lock and releases it. Failure paths: a backup taken while a writer commits two-row transactions never holds half of one (snapshot and restored copy); a restore goes on without the objects the backup recorded as lost, still stops for one it did not, and the opened store's recovery names the loss; a restore stopped by a rotten shared object leaves no database and succeeds when run again; rot in or loss of a backed-up `controller.key` is caught by `verify` and refused by `restore`; a snapshot that is truncated or gone, or a `backup.json` that is truncated or of another format, fails verification instead of crashing it; a missing, garbage or incomplete key file and a leftover `-wal` are refused before anything is written; the exposure (`admin backup rpo`) is the interval plus the later backup's duration. Six staggered kills of a process taking backups in a loop leave only backups that verify, and the next backup, a prune and a restore of the result succeed. Pruning keeps the newest and removes exactly the objects only pruned backups named. A shared copy that rotted in place with its length intact is replaced by the next backup, and a prune waits for a running create's writer lock instead of deleting its files.
- `crates/sentinel/tests/cli.rs::a_backup_taken_online_restores_onto_a_new_data_directory_that_serves`: a running controller with `[backup]` takes a backup when `POST /admin/backups` asks, `admin backup verify` passes it, `admin restore` rebuilds an empty directory, and a controller started there serves the same tenant with the same link certificate and the credential issued before the backup; `admin backup rpo` passes it within an hour and fails it at a limit of zero.
- The drill above (`crates/sentinel-store/tests/backup_drill.rs`). It is ignored by default and runs on the verification VPS with `SENTINEL_DRILL_DIR` pointing at the disk under test (and `SENTINEL_DRILL_BIG` for the size, see above): `cargo nextest run --release -p sentinel-store --test backup_drill --run-ignored only --no-capture`. The JSON record it prints is appended to `bench/r04-backup-drill.jsonl`.
