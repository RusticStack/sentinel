# Configuration

For whoever runs a controller or a worker. Settings live in three places, by who needs them and when:

| Where | What | Takes effect |
|---|---|---|
| `/etc/sentinel/server.toml`, `/etc/sentinel-worker/worker.toml` | What a program must know before it has a database: addresses, paths, keys, and what a worker's owner allows jobs to do | At the next start |
| [Settings](#settings) in the controller's database | What an administrator decides about the deployment | At once |
| Organizations, repositories and workers | Policies of one of them: quotas and retention ([retention](operate.md#storage)), limits and priority of a machine ([workers](workers.md#limits-and-priority)) | At once |

The installers write both files: `sentinel server install` ([deployment](deployment.md)) and the command of the Workers page ([workers](workers.md)). Neither holds a credential.

`sentinel server --check` and `sentinel worker --check` read a file and everything it names, say what is wrong with its line and what belongs there, and change nothing. A mistake ends a start with status 2 before the database is opened. A key of the other role is a mistake too.

## The controller's file

| Key | Default | Meaning |
|---|---|---|
| `data_dir` | `/var/lib/sentinel` | Database, key, logs, artifacts, link identity |
| `public_url` | `http://{api_listen}` | The address people and machines use, exactly as they type it: `https://`, lower case, no trailing slash. Links, OAuth and enrollment are built on it, so a deployment beyond one machine needs it |
| `listen` | `127.0.0.1:7443` | Where workers connect ([workers](workers.md#prepare-the-controller)). The installer writes `0.0.0.0:7443` |
| `api_listen` | `127.0.0.1:7080` | The API, for the web interface and the reverse proxy. It has no TLS: on another address than loopback it still answers only this machine and `trusted_proxies` |
| `trusted_proxies` | loopback | Addresses or networks that may connect to the API and whose `X-Forwarded-For` is believed ([deployment](deployment.md#trusted_proxies)) |
| `log_format`, `log_level` | `text`, `info` | `json`; `error`, `warn`, `debug`, `trace`. Also as options of the command |
| `[backup] dir` | no backups | A directory on another disk, outside `data_dir` ([backup](operate.md#back-up)). The unit may write to `/var/backups/sentinel`; another place needs `ReadWritePaths=` in a `systemctl edit sentinel-server` |
| `[mail] api_key_file`, `from` | no mail | [Email delivery](#email-delivery) |
| `[workers] address`, `releases`, `mirror` | derived | Where workers dial if that is not `public_url`'s host, and where their packages come from ([workers](workers.md#prepare-the-controller)) |

Beside the database, the data directory holds what the controller makes itself: `master.key`, which seals every stored secret and has to be backed up apart from the database ([sealed storage](operate.md#the-key)), and `controller.crt` and `controller.key`, which workers pin. A first start makes all three. If the database holds sealed values and the key is missing or another one, the controller does not start.

GitHub, registries, the mail service and the server of large files (LFS) are checked against the authorities the machine trusts, on a worker those of its machine. For a proxy with an authority of its own, add that to the machine (`update-ca-certificates`) and restart, or name a file in `SSL_CERT_FILE`, which then counts alone. An unreadable one trusts nobody.

GitHub Apps are kept in the database, sealed: they are made with one click or [added from the machine](github-app.md#from-the-machine).

Every file that holds a secret must belong to the service account with no access for anybody else, and must not be a link.

## The worker's file

Enrolling writes the first three. The rest is for the owner of the machine: how much of it the controller uses is set [on the controller](workers.md#limits-and-priority).

| Key | Default | Meaning |
|---|---|---|
| `controller`, `controller_fingerprint` | required | The link and its certificate |
| `data_dir` | `/var/lib/sentinel-worker` | Identity, caches, images, workspaces |
| `controller_fingerprint_also` | none | At most 3 more certificates, while one is [replaced](workers.md#replace-the-controllers-certificate) |
| `labels` | none | At most 16 names a pipeline can select this machine by |
| `job_network` | `none` | `egress` gives jobs outbound network and adds the label `egress`; for code you trust ([executor](architecture.md#isolation)) |
| `job_private_networks` | none | With `egress`, the private networks jobs may reach, at most 16, such as `["10.20.0.0/16"]` ([workers](workers.md#private-networks)) |
| `manual_destinations` | none | Internal `https://host[:port]` that a run without a bound repository may be fetched from ([sources](sources.md)) |
| `isolation` | `auto` | `container` or `microvm` instead of the strongest one the machine has; `microvm` refuses to start without it. A container's limits, its disk limit above all, hold against mistakes, a microVM's against intent ([isolation](architecture.md#isolation)) |
| `[microvm] firecracker`, `kernel` | no microVMs | The files a microVM needs; the installer sets them on a machine with `/dev/kvm` |
| `[microvm.windows] cloud_hypervisor`, `firmware`, `agent`, `image`, `trial` | no Windows jobs | The virtual machine monitor for Windows, its UEFI firmware, this version's `sentinel-agent.exe`, which every machine is given whatever its image was built with, and the name of a Windows image [built on this machine](windows-jobs.md). An image of an evaluation takes jobs only with `trial = true`, and until a day before the evaluation ends; one that was not activated takes none. The worker's log and `--check` say why Windows jobs are not taken |
| `[runner] image`, `sandbox` | no runners | [Runner image](#runner-image) |
| `metrics_listen` | off | A loopback address for `GET /metrics` ([monitoring](operate.md#metrics)) |
| `log_format`, `log_level` | `text`, `info` | As above |

A worker offers all its cores, its memory less an eighth (512 MiB to 2 GiB), and the free space of its data directory less an eighth. If a limit on the memory of all its jobs is smaller than the machine, that limit counts instead: of its account's slice or one above it (`MemoryMax`, `MemoryHigh`), or of the container it runs in. Several workers on one machine share it: what one of them runs counts against all. Each needs a `data_dir` of its own: a worker whose directory another process still has waits up to 50 seconds for that one to end, and then stops with status 1. A CPU or memory [limit](workers.md#limits-and-priority) on such a worker therefore states what the **whole machine** may be used for, not this worker's share: two workers limited to 8 cores on one machine run 8 cores of jobs together. Caches take at most a fifth of the disk (1 to 50 GiB), Git mirrors a tenth and images a fifth ([retention](operate.md#storage)).

## Settings

In the web interface under Platform, with `GET` and `PATCH /api/v1/admin/settings` ([API](api.md#routes)), or on the controller's machine:

```sh
sudo sentinel admin settings show
sudo sentinel admin settings set storage.log_retention_secs 2592000
sudo sentinel admin settings set source_destinations '["https://git.example.com", "ssh://git@git.example.com"]'
sudo sentinel admin settings reset storage.log_retention_secs
```

A change is checked as a whole, recorded in the audit log and in force when the command returns. In the web interface and the API a shorter time for logs or artifacts is [confirmed first and waits ten minutes](operate.md#storage). So is a smaller `backup.keep`, or a `backup.interval_secs` with which the backups reach back less far: that holds at once, and each new backup deletes those above the number. A setting nobody stated follows the default of the release.

| Setting | Default | Meaning |
|---|---|---|
| `placement_order` | `fastest` | `priority` offers work to the machine with the highest priority first ([workers](workers.md#limits-and-priority)) |
| `source_destinations` | none | The servers repositories may be fetched from, exactly: `https://host[:port]` or `ssh://user@host[:port]`, at most 128. A repository of the GitHub App needs no entry ([sources](sources.md#git-servers)). An `https` entry also lets the controller look up [image tags](pipeline-schema.md#images) at a registry inside your network |
| `auto_join` | none | [Domain auto-join](#domain-auto-join) |
| `runners.classes`, `runners.group_id` | none, 1 | [Runner classes](#runner-classes) |
| `backup.interval_secs`, `backup.keep` | 3000, 24 | When the controller backs up to `[backup] dir`: every 300 to 604,800 seconds, the newest 1 to 1,000 kept. Those [made by hand](operate.md#back-up) are not counted |
| `updates.mode` | `tell` | What becomes of a new release: `off`, `tell` or `auto` ([updates](upgrades.md#updates-from-github)) |
| `updates.from_hour`, `updates.to_hour` | 0, 0 | The hours of `auto` by the clock of the controller's machine, from the first up to the second, also past midnight. The same hour twice is the whole day |
| `storage.quota_bytes` | 0 | What all organizations may store together; 0 is unlimited |
| `storage.tenant_quota_bytes`, `storage.personal_quota_bytes` | from the disk | What an organization and a personal namespace inherit: a 20th of the disk (8 to 50 GiB) and a 100th (2 to 10 GiB); 0 is unlimited |
| `storage.soft_percent`, `storage.hard_percent` | 80, 100 | Of a quota: where an organization is warned, and where its caches go and its artifacts are refused |
| `storage.log_retention_secs`, `storage.artifact_retention_secs` | 14 and 90 days | The longest logs and artifacts are kept; 1 hour to 366 days |
| `storage.run_artifact_bytes` | 16 GiB | Artifacts one run may store; 1 MiB to 1 TiB |
| `storage.source_fetch_bytes` | 512 MiB | What the controller fetches of a repository to read the pipeline of one commit; 16 MiB to 64 GiB. An SSH server that does not accept `GIT_PROTOCOL` can make it fetch a whole history ([sources](sources.md#two-transports-one-authority)) |

What follows from the disk is not a setting: the space held back for metadata, the size of the shared cache, and how often either is looked after ([storage](architecture.md#data)).

### Domain auto-join

`auto_join` says which mail domains belong to which organization: `["example.com=acme", "example.org"]`. A person whose **verified** address is in a listed domain joins that organization as a reader at the next sign-in ([admission](accounts.md#let-a-mail-domain-in)). It is trusted because an administrator set it; there is no DNS proof.

- A bare domain names the organization after itself, with hyphens for dots (`example-org`). The organization is made when its first member joins.
- Domains are compared exactly, in lower case and punycode. A subdomain is another domain.
- A list with an entry that cannot work is refused as a whole: a domain listed twice, two domains that would share a derived name, an organization that is personal, suspended or [takes its members from GitHub](accounts.md#take-the-members-from-github). At most 1,024 entries.
- Taking a domain off the list stops new joins and removes nobody. A member an administrator removed stays removed.

### Runner classes

`runners.classes` names the GitHub Actions runner classes this deployment serves, exactly as a workflow's `runs-on:` does: `sentinel-<n>vcpu-ubuntu-2404` or `sentinel-<n>vcpu-ubuntu-2404-arm`, with `n` from 1 to 128, at most 32 of them. Without a class, runner mode serves nothing, and a job that names one is refused visibly ([intake](intake.md#runner-mode-jobs)). `runners.group_id` is the runner group an organization's runners register in; one that admits public repositories gets no runner ([runner mode](runner-mode.md#only-private-repositories)).

A worker serves a class by having its name among its `labels`. Each class reserves 1 core and 2 GiB per vCPU on the worker.

### Runner image

```toml
job_network = "egress"   # a runner registers with GitHub and fetches its job there
[runner]
image = "ghcr.io/rusticstack/sentinel-runner@sha256:0f2c…"
```

This is in the worker's file, because it is the code that runs there. The image is pinned by digest; a tag is refused. A worker without the section starts no runner and is offered none. `sandbox = "microvm"` boots a guest per runner instead of a container, needs `[microvm]`, and takes the runner guest image ([runner images](runner-images.md), [runner mode](runner-mode.md)).

## Where updates come from

`/etc/sentinel/update.toml` is optional. It belongs to root, and the controller's account has to be able to read it (mode 0644). A fork, or an installation for tests, states there whose releases it takes:

| Key | Default | Meaning |
|---|---|---|
| `repository` | `RusticStack/sentinel` | `owner/name` on GitHub |
| `key` | those in the program | The public half of the key that signs its releases, as [`signing-key.sh`](releasing.md#make-the-first-key) prints it |
| `api` | `https://api.github.com` | Another address that answers like GitHub's API. Plain `http://` is taken too, for tests: what is installed is checked by its signature |

A worker that takes its releases from such a controller needs the same `key` in `/etc/sentinel-worker/update.toml`.

## Email delivery

Verification links and invitations go out through [Resend](https://resend.com):

```toml
[mail]
api_key_file = "/etc/sentinel/resend-key"        # owned by the service account, readable to nobody else
from = "Sentinel <sentinel@example.com>"         # on a domain verified in Resend
```

It needs `public_url`, which the links are built on. Messages are queued in the database and sent by one thread to `https://api.resend.com/emails` and nowhere else, at most 8 times over their life with growing pauses. When the service refuses the key or the sender, sending stops and the log says `mail_degraded` once, then `mail_recovered`. No address, link or key is ever logged.

Without the section nothing is sent. An administrator passes on links made with `sentinel admin account email-link` and `sentinel admin invite create`.

## Host-local administration

`sentinel admin` is for whoever runs the machine the controller is on: root or the service account. While the controller runs it carries the command out itself, asked through a socket in its data directory, so nothing has to be stopped. Without a running controller the command works on the data directory directly. Run as root it becomes the directory's owner first, so the directory must not belong to root and nobody but root may be able to write above it. [The CLI](cli.md#host-administration) lists the commands.

### First-run setup without a shell

A controller without an administrator is in **setup mode**. It writes a one-time token to `setup-token` in its data directory, readable to its account alone, and to its log in the line `setup_required`; `sentinel server install` prints it. The page `/setup` asks for it and then for the administrator, the registration policy and the name of the deployment. The token works for an hour; a restart makes a new one. `sentinel admin bootstrap` does the same from a shell, and whichever comes first closes setup ([admission](accounts.md#the-first-administrator)).

## Run the processes

For development, without an installation:

```sh
target/debug/sentinel server --data-dir "$PWD/data/controller"
target/debug/sentinel worker enroll --controller-url http://127.0.0.1:7080 --config worker.toml --data-dir "$PWD/data/worker" < secret-file
target/debug/sentinel worker --config worker.toml
```

`service_initialized` in the log says that every part runs, `api_listening` and `link_listening` where. A worker runs jobs only with rootless Podman on cgroup v2 ([development](development.md#set-up)); it says `executor_unavailable` with the reason until it can.

## Starting, stopping and exit status

Both services tell systemd when they are ready and what they are doing. `SIGTERM`, `SIGINT` and `SIGHUP` stop them: the controller within 25 seconds, also during a backup, a worker within 45, in which it hands its jobs back. A second signal ends the process at once. If a thread that a service cannot run without ends, the service stops with status 1, `thread_ended` names it in the log, and systemd starts the service again.

| Status | Meaning |
|---|---|
| 0 | Stopped as asked, or the check passed |
| 1 | It could not start or go on; the last lines of the log say why |
| 2 | The command line or the configuration is wrong; not started again by the units |
| 3 | The controller no longer knows this worker; not started again |
| 130 | Ended by a second signal |
