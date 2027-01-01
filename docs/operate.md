# Operate a controller

For whoever keeps Sentinel running: is it healthy, what to watch, how much it stores, how to back it up and get it back, and what to do when something is wrong. Installing is in [deployment](deployment.md), [updates](upgrades.md) have a page of their own; machines that run jobs in [workers](workers.md).

## Is it healthy

| Ask | Answer |
|---|---|
| `systemctl status sentinel-server` | Whether it runs, and what it is doing |
| `GET /api/v1/health`, no sign-in | `200`, or `503` while it stops or has lost a part it needs. It then ends by itself and systemd starts it again |
| `GET /api/v1/ready`, no sign-in | `200` when it can read and write its database, `503` otherwise. Use this one for a load balancer or an uptime check |

```json
{ "ready": true,
  "checks": { "stopping": false, "store_reads": true, "store_commits": true, "ended_thread": null },
  "degraded": ["no_workers_connected"] }
```

`degraded` lists what works but needs attention. It is there only for a platform administrator, with a session or a token, because it depends on every organization:

| Code | Meaning | Do |
|---|---|---|
| `disk_below_watermark` | Too little free space: no new jobs, uploads or artifacts until it recovers | [Free space](#storage) |
| `backup_failing` | The schedule's last backup failed, even if one by hand has worked since | Read the backups page, or the log |
| `backup_incomplete` | The last backup is usable, but some stored files were missing or damaged and are not in it | `sudo sentinel admin objects verify` names them |
| `no_workers_connected` | No machine is connected | [Workers](workers.md) |

## Logs

Both services write to the journal: `journalctl -u sentinel-server`, `journalctl -u sentinel-worker`. Every line has an `event` that does not change with the wording. `log_format = "json"` and `log_level` are in the [configuration](configuration.md). The log names no secret, no address of a person and no output of a job; job output is on the run's page.

**Platform > Service log** shows the last 256 warnings and errors of the controller without a login on the machine. It is held in memory, so a restart empties it, and it has no lines of the web interface or the workers. It leaves out what `log_level` leaves out, and the setup token.

| Event | Meaning | Do |
|---|---|---|
| `service_initialized`, `api_listening`, `link_listening` | The controller is up | |
| `setup_required` | There is no administrator yet; the line has the setup token | [Set up](accounts.md#the-first-administrator) |
| `thread_ended` | A part ended unexpectedly; the service stops and starts again | Report it, with a [diagnostic bundle](#ask-for-help) |
| `maintenance_rows_skipped` | A damaged row or file was passed over; the rest goes on | `sentinel admin diagnostics --integrity`, then consider a restore |
| `mail_degraded` | The mail service refuses the key or the sender | Correct `[mail]` |
| `checks_paused`, `checks_failed` | Results do not reach GitHub at the moment; they are kept and sent later | [Checks](checks.md) |
| `api_peer_refused` | Somebody who is neither on this machine nor in `trusted_proxies` tried to connect to the API; said once | Expected for a stranger; if your proxy gets no answer, add its address |
| `diagnostic_loss` | The log itself was too slow and lines were dropped | |
| `executor_unavailable` | A worker cannot run jobs; the reason follows. It tries again by itself | Usually Podman or cgroup v2 ([workers](workers.md)) |
| `image_pull_failed` | A worker could not fetch an image. The line has Podman's whole error with the mirrors and proxies of that machine, which the run's page leaves out, and does not name the image | That machine's `registries.conf`, proxy and network |
| `offer_refused_low_disk` | A worker has too little free space for a job | Free space on that machine |
| `attempt_cleanup_failed` | A worker could not remove what a job left. It tries again, at least once a minute. What the job reserved stays taken while something of it may still use memory | Nothing yet |
| `container_unseen` | The worker did not find the cgroup of a job's container. The job runs as usual, but if its lease is lost, only Podman can end it | If it comes with every job, that machine's Podman |
| `sandbox_stuck` | The container or microVM of a job could not be removed for ten minutes; said once | That machine's Podman, for a microVM its `systemctl --user`. A restart of the worker removes what is left before it takes jobs |

## Metrics

`GET /api/v1/metrics` answers in the Prometheus text format. It needs a token of a platform administrator:

```sh
sudo sentinel admin token issue --user root --name prometheus --scope platform-admin --expires-in 90d > sentinel-token
```

```yaml
scrape_configs:
  - job_name: sentinel
    scheme: https
    metrics_path: /api/v1/metrics
    authorization: { credentials_file: /etc/prometheus/sentinel-token }
    static_configs: [{ targets: ["ci.example.com"] }]
```

A token lasts at most 90 days, so plan to replace it. No metric names an organization, repository, person or machine.

| Metric | What |
|---|---|
| `sentinel_jobs_waiting{state}`, `sentinel_jobs_oldest_queued_seconds` | Jobs that wait (`queued`, `blocked`) and how long the oldest ready one has |
| `sentinel_attempts_held` | Jobs on workers now |
| `sentinel_workers{state}` | `enrolled`, `connected`, `draining`, `no_disk`, `held_off` ([lost several jobs in a row](workers.md#a-worker-that-loses-jobs)) |
| `sentinel_link_events_total{event}` | What happened on the connections to workers |
| `sentinel_storage_free_bytes`, `_reserve_bytes`, `_metadata_bytes`, `_stored_bytes`, `_inflight_bytes`, `_admission_open` | The disk; `_admission_open` is 0 when new work waits for space |
| `sentinel_storage_class_bytes{class}` | `artifacts`, `uploads`, `logs`, `remote_cache`, `worker_cache` |
| `sentinel_storage_tenants{state}` | Organizations that are `ok`, `soft` or `hard` against their quota |
| `sentinel_backup_last_success_seconds`, `_last_failed` | Backups of the schedule, when configured. Those by hand do not count |
| `sentinel_backup_last_objects_lost` | What the newest backup lacks, whoever asked for it |
| `sentinel_github_check_publications{state}`, `sentinel_github_oldest_pending_seconds` | Results on their way to GitHub |
| `sentinel_mail_outbox{state}`, `sentinel_mail_oldest_pending_seconds` | Mail, when configured |
| `sentinel_http_requests_total{class}`, `_request_duration_seconds`, `_rate_limited_total`, `_streams`, `_parked_polls` | The API |
| `sentinel_http_waiting_refused_total{limit}` | Event streams and long polls refused at the limit of a `user`, an `organization` or `all` together. The answer itself does not say which |
| `sentinel_auth_refusals_total{reason}` | Refused requests. A rise is a probe, or a withdrawn token still in use |
| `sentinel_maintenance_rows_skipped_total` | Damaged rows and files |
| `sentinel_process_*`, `sentinel_remote_cache_bytes`, `sentinel_log_writers_open`, `sentinel_build_info` | The process |

Worth an alert:

```text
sentinel_storage_admission_open == 0
sentinel_workers{state="connected"} == 0
sentinel_jobs_oldest_queued_seconds > 900
time() - sentinel_backup_last_success_seconds > 7200
sentinel_backup_last_objects_lost > 0
increase(sentinel_maintenance_rows_skipped_total[1h]) > 0
sentinel_storage_tenants{state="hard"} > 0
sentinel_github_oldest_pending_seconds > 600
sentinel_mail_oldest_pending_seconds > 1800
increase(sentinel_http_requests_total{class="5xx"}[10m]) > 0
```

A worker has its own metrics, without a sign-in and only on a loopback address: set `metrics_listen` in its [configuration](configuration.md#the-workers-file) and read `GET /metrics`. `sentinel_worker_ready` and `sentinel_worker_connected` say whether it takes work, `sentinel_worker_disk_free_bytes` its space, `sentinel_worker_spool_bytes` and `_reports_pending` what it has not delivered yet, and `sentinel_worker_cache_*` what its caches do.

## Storage

Everything has a limit in size, and everything but the database one in age. Set the limits of the deployment in the [settings](configuration.md#settings), those of one organization on the organizations page, those of a repository on its organization's storage page.

| What | Kept for | Limited by |
|---|---|---|
| Artifacts | What the pipeline asks (`retain`), at most what its class and the settings allow | Quota of the organization and repository, 16 GiB in one run |
| Uploads | At most a day until they are finished | The same quota |
| Job logs | 14 days | 256 MiB for one job. They count towards the quota and are never refused for it |
| Shared cache on the controller | Until the space is needed | A tenth of the disk, 1 to 50 GiB |
| Caches, images and Git mirrors on a worker | 14 days without use (images until the space is needed) | Shares of its disk ([configuration](configuration.md#the-workers-file)) |
| Runs, jobs, audit | For good | Nothing removes them |

Artifact classes: `debug` is kept at most 7 days, `standard` 30, `evidence` and `release` 90. A byte of a `release` artifact counts twice towards its repository's quota. An organization administrator can **pin** an artifact; it is then kept, and counted, until unpinned.

**Quotas.** An organization may store a twentieth of the disk (8 to 50 GiB) and a personal namespace a hundredth (2 to 10 GiB), unless you set something else; 0 is unlimited. A repository's own quota and retention can only be lower than its organization's.

| Use of the quota | What happens |
|---|---|
| 80 % | Its administrators are told once, by mail or on the storage page, and again only after use fell below 75 % |
| 100 % | Its shared cache is dropped, then new artifacts and uploads are refused, with the numbers in the message. Jobs and logs go on |

**The disk.** The controller holds back a reserve for its database: a 64th of the disk (1 to 16 GiB), or twice the size of the database if that is more. When free space falls to a 32nd of the disk (2 to 32 GiB) above the reserve, new jobs, uploads and artifacts wait until there is twice that. The controller keeps the free space of each hour for a week. When at that rate the disk is full within 7 days, the pages of the platform say so, the journal has `disk_filling`, and its administrators get a mail where [mail](configuration.md#email-delivery) is set up, at most once a week. It takes a day of figures first. To make room, clean up, lower a retention or a quota, or use a larger disk. Do not delete files in the data directory yourself: they count as damage.

A changed retention also applies to what is stored: logs follow it in both directions, artifacts only get shorter. A shorter time deletes, so the page first counts what would go, then asks for the name and the password, as for a clean-up below, and holds ten minutes later. Until then the page shows it with a button that calls it off, and the audit has both. `sentinel admin settings set` on the controller's machine asks nothing and holds at once. Expired content goes within minutes after that. The storage page shows what was removed.

**Who takes it.** The page Storage and backups of the platform lists the organizations by what they take, the largest first, and each opens its repositories: artifacts, logs and shared cache. An organization's administrators see their own repositories on its storage page. The size of the database and of the backups stands beside it; backups are measured each time one is made.

**Clean up before the time is over.** On its storage page an administrator of an organization deletes its logs or its artifacts older than a number of days, of one repository or of all; an administrator of the platform does so for any organization, from Storage and backups. The first dialog counts what would go. The second has the name typed in and asks for the password, and for a code where the account has a second factor, each time. An account that only signs in with GitHub needs an [authenticator app](accounts.md#confirm-it-is-you) for this. It begins ten minutes later and can be called off until it is done. The space of logs comes free at once, that of artifacts a day after they went. On the controller's machine:

```sh
sudo sentinel admin storage usage                      # by organization; --tenant NAME by repository
sudo sentinel admin storage clean --tenant acme --kind logs --older-than 30d                  # only says what would go
sudo sentinel admin storage clean --tenant acme --kind logs --older-than 30d --confirm acme   # deletes it
sudo sentinel admin storage call-off --tenant acme ID
```

What is pinned is judged when the deleting begins, so an artifact that is unpinned in those ten minutes goes too. Runs, their results and what steps wrote about themselves stay. So does anything of a run that has not ended, or that was started again and ended within those days, a pinned artifact, and the log of a run that has one. The run says when its log was deleted and by whom, and the audit has the request.

The database grows with every run and never shrinks. Watch `sentinel_storage_metadata_bytes`: each backup copies it whole, and the reserve grows with it.

## Back up

A backup is a consistent copy of the database, artifacts, logs and the controller's certificate, made while it runs. Name a directory on another disk in `server.toml` and restart:

```toml
[backup]
dir = "/mnt/backup/sentinel"
```

The unit may write only to `/var/backups/sentinel` besides its data; for another place add `ReadWritePaths=` with `systemctl edit sentinel-server`. From then on there is a backup every 50 minutes and the newest 24 are kept (`backup.interval_secs`, `backup.keep`). Only new files are copied, but every file is read and checked, so a backup keeps no damage. In the worst case you lose the interval plus the time one backup takes.

**The key is not in it.** `/var/lib/sentinel/master.key` opens every stored secret, so a backup with it would be worth stealing. Copy it once to another safe place, such as a password manager, and again after every [change of the key](#the-key). Without it everything else comes back, but secrets, second factors, repository credentials and the GitHub App have to be set up again.

```sh
sudo sentinel admin backup create --to /mnt/backup/sentinel     # now; the storage page has a button too
sudo sentinel admin backup list --dir /mnt/backup/sentinel
sudo sentinel admin backup verify --dir /mnt/backup/sentinel    # reads everything; exit status 2 when something is wrong
```

Backups made by hand are counted apart: in the controller's directory the newest 3 of them stay. They delete none that the schedule made, the schedule deletes none of them, and it does not wait longer because of one. In any other directory, and while the controller is stopped, `backup create` deletes nothing.

Run `verify` every week and after every problem with a disk. Copy the directory off the machine with a tool of your choice.

## Restore

On the same machine after a loss, or on a new one after `sentinel server install`, into a data directory without a database:

```sh
sudo systemctl stop sentinel-server
sudo mv /var/lib/sentinel /var/lib/sentinel.broken
sudo install -d -m 700 -o sentinel-server -g sentinel-server /var/lib/sentinel
sudo sentinel admin restore --from /mnt/backup/sentinel --key /secure/master.key
```

`--id` picks a backup other than the newest. Then start the controller.

Root may read the backup and the key, but the restore itself runs as the account that owns the data directory. That directory must therefore exist, must not belong to root, and nobody but root may be able to write to the directories above it; the command stops and says so otherwise. Files of the backup that only root can read are all opened first, so a very large backup should be readable to the account.

Every file is checked while it is copied, and the database comes last, so an interrupted restore can simply be run again. A file that was already lost when the backup was made is named and left out.

Workers, tokens and sessions keep working, because the certificate and the database are the old ones. What happened after the backup is gone. If the machine has a new address, point the name in `public_url` at it. Try a restore on a spare machine once before you need it; how long it takes depends on the amount of data and the disks ([performance](performance.md)).

## The key

`master.key` in the data directory encrypts secrets, second factors, repository credentials, the GitHub App's credentials and queued mail. The controller makes it at its first start and refuses to start, with status 2, when the key is missing or does not fit the database. It belongs to the service account and nobody else may read it.

To replace it, for example because a copy may have been seen:

```sh
sudo systemctl stop sentinel-server
sudo sentinel admin key rotate --backup /secure/master.key.old
sudo sentinel admin key reseal --retire --backup /secure/master.key.both
sudo systemctl start sentinel-server
```

`rotate` adds a new key and keeps the old one for what it encrypted. `reseal` encrypts everything again, and `--retire` then drops the old key. It can be interrupted and run again. Root can put the copies where only root can read; the rest runs as the owner of the data directory, as a restore does. A copy goes to a new file outside the data directory; an empty one that a failed attempt left is used again. Keep the old key file as long as you keep backups from before; those can still be opened with it, so after a real leak also replace the secrets themselves. Every download link that is out stops working.

## Ask for help

```sh
sudo sentinel admin diagnostics > bundle.json                   # --integrity also checks the database file
```

The bundle has versions, counts, readiness, storage and backup state, and the workers with the names you gave them. It has no names of people, organizations or repositories, no addresses, paths, secrets or log text. Read it before you send it. `GET /api/v1/admin/diagnostics` answers the same.
