# CLI and process configuration

The `server` and `worker` roles of the `sentinel` binary share one process lifecycle: command parsing, configuration validation, data-directory initialization and clean signal-driven exit. Structured diagnostics, monotonic timing and bounded execution lanes are in [runtime foundations](runtime-foundation.md).

## Build and inspect

For shared Cargo shortcuts and contributor prerequisites, see [Development](development.md).

```sh
cargo build --locked --release --features server,worker
./target/release/sentinel --version
./target/release/sentinel --help
./target/release/sentinel server --help
./target/release/sentinel worker --help
```

The role build command requires Linux. Portable CLI builds use `cargo build --locked --release` and support help/version on Linux and Windows. Requesting a role omitted from the build produces an explicit unavailable-role error. Help describes both roles even in CLI-only builds; it does not indicate role availability. No command defaults to starting a service.

`--version` (also accepted after the subcommand) reports the package version from Cargo metadata.

## Configuration contract

Each role accepts:

| Option | Behavior |
|---|---|
| `--config FILE` | Read this UTF-8 TOML file; relative file paths resolve from the working directory |
| `--data-dir PATH` | Override the data directory; must be absolute |
| `--check` | Validate and print the effective data directory, then exit without creating directories, installing signal handlers or starting the lifecycle |
| `--log-format text\|json` | Internal diagnostic format; defaults to `text` |
| `--log-level error\|warn\|info\|debug\|trace` | Diagnostic verbosity; defaults to `info` |

Precedence is **built-in role defaults < explicit config file < command-line flags**. There is no implicit config discovery, shell expansion or dotenv loading, and no environment override of these options; the variables a role reads are listed below (`[mail]` keys, `SENTINEL_AUTO_JOIN_DOMAINS`, `SENTINEL_MANUAL_DESTINATIONS`). A supplied configuration file must be valid even when a flag overrides a setting.

The complete current file schema is:

```toml
data_dir = "/srv/sentinel/controller"
log_format = "text"
log_level = "info"
# server only: where workers connect (default 127.0.0.1:7443) and where the API answers (default 127.0.0.1:7080)
listen = "0.0.0.0:7443"
api_listen = "127.0.0.1:7080"
# server only: the deployment-facing base URL; it is the OAuth issuer ([OAuth](oauth.md)). Absent = http://{api_listen}
public_url = "https://ci.example.com"
# server only: the reverse proxy's networks, whose X-Forwarded-For is believed. Absent = loopback only
trusted_proxies = ["127.0.0.1"]
# server only: how free workers are ordered once hard admission has decided what each may take:
# "fastest" (default, earliest expected finish) or "priority" (the operator's host priority first, then speed)
# placement_order = "fastest"
# both roles: internal https authorities an unbound repository's manual remote may name (default none; see "Manual remote destinations")
# manual_destinations = ["https://git.corp.internal:8443"]
# worker only: where to dial the controller (host name or IP address, and port) and the fingerprint it logged at `link_listening`; enrolling writes both ([workers](workers.md))
controller = "ci.example.com:7443"
controller_fingerprint = "<64 lower-case hex characters>"
# worker only, during a controller certificate rotation: further fingerprints trusted beside the one above (at most 3); remove the old one once every worker reconnected ([rotation](workers.md#replace-the-controllers-certificate))
# controller_fingerprint_also = ["<64 lower-case hex characters>"]
cpu_millis = 8000                  # override measured capacity (default: every core); the WHOLE host's, see below
memory_bytes = 34359738368         # override measured capacity (default: total less a host reserve); the whole host's
git_mirrors = true                 # keep per-repository object mirrors under <data_dir>/mirrors (default on; [mirrors](mirrors.md))
labels = ["linux", "gpu"]          # scheduling labels this worker selects work by; at most 16, each 1-128 bytes (default none)
job_network = "none"               # "egress" gives job containers and microVM guests outbound network (rootless pasta; containers have no route to this host's loopback, guests none to the host's addresses, loopback, link-local and metadata addresses or the controller link) and adds the label "egress"; operator-granted, trusted code only (default "none"; [executor](executor.md#job-network), [microVM network](executor.md#network-m05))
isolation = "auto"                 # default executor for jobs that state none: "auto" (a microVM where /dev/kvm is usable and the microVM executor is set up, else rootless Podman), "container" or "microvm" (refused at start where microVMs cannot run); the worker logs runtime_selected with what it detected ([plan 16.8](../plan.md#168-microvm-execution-on-kvm-hosts))
disk_bytes = 1073741824            # scratch disk offered to jobs; default: the data directory's free space less an eighth (clamped to 512 MiB-2 GiB), re-measured while the worker runs; a stated value is fixed; a platform that cannot measure it offers none, and no job is placed there
spool_reserve_bytes = 1073741824   # free space the log spools never write the data directory below (default 1 GiB; 0 = none)
spool_quota_bytes = 4294967296     # bytes every attempt's log spool may hold together (> 0, default 4 GiB); output past either is declared as log gaps ([logs](logs.md))
cache_budget_bytes = 53687091200   # what the local cache may hold (≥ 64 MiB); a published generation is capped at a quarter of it, see [cache](cache.md); default a fifth of the data file system, 1-50 GiB ([retention](retention.md))
mirror_budget_bytes = 53687091200  # what the Git mirrors may hold (≥ 64 MiB); default a tenth, 1-50 GiB
image_budget_bytes = 53687091200   # what each image store may hold (≥ 64 MiB); default a fifth, 2-50 GiB; least recently used images no container holds go first
metrics_listen = "127.0.0.1:9464"  # loopback address answering `GET /metrics` for a local scraper (default off; [monitoring](monitoring.md))

# worker only: Firecracker execution on a KVM host; absent disables microVM execution
[microvm]
firecracker = "/opt/sentinel-worker/current/microvm/firecracker"  # Firecracker executable
kernel = "/opt/sentinel-worker/current/microvm/vmlinux" # pinned Linux guest kernel; the x86_64 worker package carries all three files (docs/releasing.md#microvm-assets)
agent = "/opt/sentinel-worker/current/microvm/sentinel-agent"     # static Linux guest agent executable
snapshots = true                             # start VMs from snapshots of a booted guest of their shape (default true); false boots every VM cold ([executor](executor.md#snapshot-warm-start-m06))

# worker only: a registry pull-through cache for the registries job images are pulled from; absent, pulls
# go straight to the registry ([cache](cache.md#registry-pull-through-cache))
[registry_cache]
budget_bytes = 21474836480         # what the cache may hold on disk, across every tenant and trust scope (at least 64 MiB; default a tenth of the data file system, 1-50 GiB)
registries = ["docker.io", "ghcr.io"]  # 1-8 registry hosts whose pulls are cached (default ["docker.io"]); anything else pulls directly

# server only: how machines are enrolled ([workers](workers.md)); every key is optional
[workers]
address = "ci.example.com:7443"    # where workers dial; default: public_url's host and listen's port, or listen itself when it names one address
releases = "/opt/sentinel/workers" # the worker archives and their SHA256SUMS; default: `workers` beside the directory of this program
mirror = "https://mirror.example.com/sentinel"  # machines download the archives from here instead of from this controller

# either role: remote cache hydration; absent or `enabled = false` keeps every lookup local
[remote_cache]
enabled = true                     # default; the controller holds offered objects, the worker fetches/offers them
budget_bytes = 53687091200         # server only: what the controller's store may hold (≥ 64 MiB); one bundle may be at most a quarter of it plus its listing, see [cache](cache.md); default a tenth of the data file system, 1-50 GiB

# server only: the optional external S3 copy of objects and finished logs ([s3](s3.md)); absent keeps everything on the local disk only
[s3]
endpoint = "https://s3.eu-central-1.amazonaws.com"  # http(s)://host[:port], no path
region = "eu-central-1"
bucket = "sentinel-ci"
prefix = "prod/"                   # optional; ends in '/'
path_style = false                 # true for most self-hosted services
ca_file = "/etc/sentinel/s3-ca.pem"  # optional, absolute: trust these CAs instead of the Mozilla roots
credentials_file = "/etc/sentinel/s3.credentials"  # absolute, owner-only: access_key_id, secret_access_key[, session_token]
part_bytes = 16777216              # 5-512 MiB (default 16 MiB)
local_bytes = 0                    # replicated objects kept locally up to this; 0 (default) keeps all
backlog_bytes = 67549713920        # unreplicated bytes past which new artifacts and uploads wait (default a sixteenth of the data file system, 1-64 GiB)

# server only: scheduled online backups ([backup](backup.md)); absent takes none (use `admin backup create` beside a stopped controller)
[backup]
dir = "/mnt/backup/sentinel"       # absolute, outside data_dir: another disk or a mounted volume
interval_secs = 3000               # 300..604800 (default 3000: interval + a backup's duration is the recovery point, objective 1 h)
keep = 24                          # newest backups kept (1..1000, default 24)

# server only: optional email delivery of verification and invitation links through Resend ([admission](admission.md#email-identity-and-email-invitations)); absent = nothing is sent and `sentinel admin` mints links. Needs public_url. Each key has an environment override (below)
[mail]
api_key_file = "/etc/sentinel/resend-key"   # absolute, owner-only file holding the Resend API key
from = "Sentinel <sentinel@example.com>"    # the sender: `addr@domain` or `Name <addr@domain>`, on a domain verified in Resend

# server only: disk admission, quotas and retention ([retention](retention.md), [storage](storage.md#disk-admission-quotas-and-reclamation))
[storage]
reserve_bytes = 16777216000        # held back for metadata and log evidence (≥ 64 MiB); default a 64th of the data file system, 1-16 GiB; never less than twice the metadata database
low_watermark_bytes = 33554432000  # discretionary writes refuse when free space above the reserve falls under this; default a 32nd, 2-32 GiB
high_watermark_bytes = 67108864000 # …and admit again above this (≥ low); default twice low
quota_bytes = 0                    # cap on what every tenant stores together (objects, uploads, logs); 0 = unlimited (default)
tenant_quota_bytes = 53687091200   # default cap an organization tenant inherits, the same kinds of bytes; unset = a 20th of the data file system (8-50 GiB, 50 GiB on the reference host); 0 = no default at all ([retention](retention.md#the-default-limit))
personal_quota_bytes = 10737418240 # the same for a personal namespace; unset = a 100th of it (2-10 GiB, 10 GiB there); 0 = no default
soft_percent = 80                  # percent of that cap where a tenant is warned, nothing refused (1..=100); a tenant may lower it
hard_percent = 100                 # percent where its caches are evicted and its artifacts refused (1..=100, at least soft_percent); a tenant may lower it
log_retention_secs = 1209600       # finished attempt logs kept this long unless a tenant or repository says otherwise (1 h .. 366 d, default 14 d)
artifact_retention_secs = 7776000  # longest a pipeline's `retain` may keep an artifact; longer is shortened to it (1 h .. 366 d, default 90 d)
run_artifact_bytes = 17179869184   # artifact bytes one run may store (1 MiB .. 1 TiB, default 16 GiB)
attempt_log_bytes = 268435456      # stored log bytes one attempt may produce (1 MiB .. 4 GiB, default 256 MiB); past it frames are refused and declared as gaps
sweep_interval_secs = 300          # the maintenance pass runs on its own thread at most this often (5..86400)
artifact_default_class = "standard" # the class an artifact that names none takes; must be one of [storage.classes]

# Artifact retention classes ([retention](retention.md#artifact-classes-and-pins)). Omit the section
# for `debug` (7 d, weight 1), `standard` (30 d, 1), `evidence` (90 d, 1) and `release` (90 d, 2).
[storage.classes.debug]
max_age_secs = 604800               # longest an artifact of the class is kept (1 h .. artifact_retention_secs); a pipeline's `retain` is shortened to it
weight = 1                          # how many times the artifact's bytes count against its repository's quota (1..100)
[storage.classes.release]
max_age_secs = 7776000
weight = 2
```

The three common fields are optional in the file; `listen`, `api_listen`, `public_url`, `placement_order` and `[storage]` are refused for the worker and the worker keys (`controller`, `controller_fingerprint`, `controller_fingerprint_also`, `cpu_millis`, `memory_bytes`, `git_mirrors`, `labels`, `job_network`, `isolation`, `disk_bytes`, `spool_reserve_bytes`, `spool_quota_bytes`, `cache_budget_bytes`, `mirror_budget_bytes`, `image_budget_bytes`, `metrics_listen`), and `[microvm]` and `[registry_cache]` for the server, as are `[remote_cache] budget_bytes`, `[s3]`, `[backup]` and `[workers]` for the worker; `controller` and `controller_fingerprint` are set together or not at all, and the other worker keys (including `controller_fingerprint_also`) need them. A worker without a controller configured idles as a lifecycle-only process. Empty files use the logging defaults above and the role data path:

- Server: `/var/lib/sentinel`
- Worker: `/var/lib/sentinel-worker`

**Several worker identities on one machine.** The controller counts the reservations of every identity that reports the same host against each one's report, because each identity measures the same machine ([storage](storage.md#fleet-placement)). A worker reports its host as a digest of `/etc/machine-id` and the kernel's boot id, so a cloned machine image that kept the original's machine id is its own host, and a container without `/etc/machine-id` still shares a host with every other identity on its kernel. A `cpu_millis`/`memory_bytes` override on such identities must therefore state the **whole host's** capacity, not a share of it: two identities overridden to `cpu_millis = 8000` on one 16-core host share 8,000 millicpu between them, not 16,000. An identity that can read neither `/etc/machine-id` nor `/proc/sys/kernel/random/boot_id` reports no host id and is accounted alone, so several of those on one machine can oversubscribe it — size their overrides so their sum fits. The host id is the worker's own claim: a worker credential can make another host look busier, never its own look larger.

`public_url` is the URL clients reach the API at, exactly: an absolute `https://` URL (plain `http://` only for a loopback host), lower-case scheme and host, no default port, no trailing slash, query or fragment; a path prefix is kept (`https://ci.example.com/sentinel`). It names the OAuth issuer, every endpoint in the authorization-server metadata and the API's `resource`, so it must be what the CLI is given as `--server`. Behind a reverse proxy set it. With the web interface ([web interface](web-ui.md)) the proxy sends the whole origin to `sentinel-web`, which forwards `/api/*`, `/.well-known/*`, `/oauth/*`, `/device`, `/auth/github/*` and `/mcp` to `api_listen`, so `public_url` is the web interface's origin; without it, forward those routes to `api_listen` directly. With a path prefix (controller only; the web interface is served at the root of its origin), every URL Sentinel hands out (metadata, the consent and device pages' forms and sign-in) stays under the prefix, and the proxy may strip the prefix or forward it unchanged — both route. For generic OAuth clients also forward the host-root RFC 8414 / RFC 9728 locations, `/.well-known/oauth-authorization-server/<prefix>`, `/.well-known/oauth-protected-resource/<prefix>/api/v1` and `/.well-known/oauth-protected-resource/<prefix>/mcp`, unchanged ([OAuth](oauth.md#issuer-and-metadata)). Have the proxy set `X-Forwarded-For`: unauthenticated OAuth requests are rate-limited per client, and only requests arriving from a `trusted_proxies` network are counted under that header's last address. `placement_order` (server only) is `"fastest"` (the default: the fastest eligible host is offered work first) or `"priority"` (the host priority an administrator approved for each worker, `sentinel admin worker policy --priority`, orders free workers ahead of speed; ties fall back to speed). Priority never widens what a worker may take: tenant, pool, architecture, OS, isolation, label, disk, CPU and memory admission run first ([workers](workers.md)). `trusted_proxies` (server only) lists at most 64 IP addresses or CIDR networks with zero host bits (`trusted_proxies = ["127.0.0.1", "10.0.0.0/24"]`); absent means loopback only (`127.0.0.0/8`, `::1`). List only the proxy's own addresses: any other peer, including a private-network neighbour that reaches `api_listen` directly, is keyed by its own address whatever header it sends. A proxy on another host must be listed, or every client behind it shares one allowance. Without it the issuer is `http://{api_listen}`, correct only for direct loopback use. The server also runs a maintenance tick every ten minutes that purges expired sessions, API credentials, sign-in state, OAuth rows (including DCR/CIMD client registrations that hold no grant after 24 hours) and idempotency records (older than 24 hours) in bounded batches of 1,000 rows per kind, ticking every second instead while a kind still fills its batch; validation never depends on it.

Use separate directories for the two roles. Paths must be absolute, non-root, and contain no `..` components. An existing non-directory is rejected. Existing directory contents are preserved. Data directories are trusted operator-managed paths; Sentinel does not provide an artifact extraction sandbox or a single-process directory lease. Ownership and access permissions follow the service account; Sentinel does not elevate privileges or change ownership. A data directory it creates is `0700`, whatever the umask, and one that already exists keeps its mode but is reported (`data_dir_permissive`) when it is open to other accounts. A worker creates what it keeps under it — `workspaces/`, `spool/`, `attempts/`, `mirrors/`, `cache/` and the secret staging directory — owner-only too.

Configuration input must be a regular file, valid UTF-8, and at most **64 KiB**. Unknown/duplicate keys, wrong field types and malformed TOML fail validation. Parser failures report the expected schema without echoing input values. There are no credential fields in this schema; enrollment credentials have a separate interface, and source credentials are sealed in the database.

Optional on-disk controller state configures sources ([sources](sources.md)), event intake ([intake](intake.md)) and the remote cache; each is used at startup when present:

- `<data_dir>/source-destinations.json` — a JSON array of at most 128 approved authorities (`https://host[:port]`, `ssh://user@host[:port]`). A source binding whose remote is not exactly one of them is refused. Absent means no binding can be created.
- **One-click GitHub App setup** replaces the three GitHub files below: a platform administrator creates the App from the web interface and its credentials are sealed in the database, taking effect without a restart ([GitHub App](github-app.md)). When any of `github-app.json`, `github-webhook.json` or `github-sign-in.json` exists, the files take precedence and one-click setup is refused.
- `<data_dir>/github-app.json` — `{"app_id": 1234, "private_key_file": "/absolute/owner-only.pem"}` for the GitHub App association, plus two optional fields: `public_url`, the web interface's origin used for a check's `details_url` (an origin with no path, refused otherwise; falls back to the server's `public_url`, and a server `public_url` with a path prefix then publishes checks without a link; [checks](checks.md#details-link-contract)), and `api_url`, another GitHub API endpoint (Enterprise, or a loopback stub), and two for GitHub-backed organizations ([GitHub sign-in](github-sign-in.md#github-backed-organizations)): `member_recheck_secs` (60–86,400, default 3,600), how often a settled member is confirmed with GitHub, and `member_grace_secs` (300–2,592,000, default 86,400, at least twice the recheck interval), how long an unconfirmed member keeps access while GitHub cannot be asked; the App also needs the organization permission **Members: read** for these. The PEM must be a regular file, not group- or world-readable, at most 16 KiB, PKCS#1 or unencrypted PKCS#8. The App key is never stored in the database.
- `<data_dir>/remote-cache/` — the controller's remote cache store: objects workers offered so another worker can hydrate them without the WAN. Created at server start; without a configured store every cache need and offer is refused `denied`; the store is reclaimed every 10 minutes to one bundle per entry and `[remote_cache] budget_bytes` (default sized from the disk, 50 GiB on the 1 TB reference host) ([cache](cache.md), [retention](retention.md)). The API also sets it through `Controller::set_remote_cache`.
- `<data_dir>/github-sign-in.json` — GitHub web sign-in on the browser pages: `{"client_id": "Iv1.…", "client_secret_file": "/absolute/owner-only-file"}`, plus `web_url` and `api_url` together for GitHub Enterprise Server (both `https://`; absent means github.com). The client secret lives only in that file — a regular, owner-only file of at most 4 KiB, one trailing newline dropped — never in this JSON, the TOML configuration, the database or a log line; startup logs `github_sign_in_enabled` with the (public) client ID. Register the GitHub OAuth app's callback as exactly `{public_url}/auth/github/callback`. Without the file, the `/auth/github/*` routes do not exist and no page offers the button. There is no organization allow-list: who may sign in is decided by linked identities and [admission](admission.md) ([GitHub sign-in](github-sign-in.md#browser-routes)).
- `<data_dir>/github-webhook.json` — `{"secret": "…"}` for GitHub webhook signature verification; the secret is 16–256 printable ASCII bytes and the file must be owner-only. Without it the GitHub intake route does not exist.
- **Secret files** — the webhook file, the GitHub App key and the sign-in client secret file are opened once, never through a symbolic link, and judged on the open handle like `master.key`: a regular file owned by the controller's user with no group or other access; anything else is refused at startup without echoing a path or a value. Wiping of a secret's memory uses volatile writes (`zeroize`), and installation tokens are wiped when released (the HTTP client's own copy of the request header is outside that: wiping is best effort, as for [secret delivery](protocol.md)).

**Manual remote destinations.** `manual_destinations` (server and worker files; flag `--manual-destinations a,b`) lists the exact `https://host[:port]` authorities that an unbound repository's manual remote may name although they are not public DNS names or resolve to private addresses. Each entry has a lower-case host, an optional port and nothing else; at most 128, no duplicates; anything else (a path, user, `http://`, `ssh://`) stops the start with exit 2. Precedence is flag, then file, then the environment variable `SENTINEL_MANUAL_DESTINATIONS` (comma-separated, read once per process, unusable entries skipped); a configured list, even an empty one, replaces the variable. The controller and every worker that fetches manual remotes need the same list. Unset everywhere (the default), only public names resolving to globally routable addresses are fetched ([sources](sources.md)).

Source credentials themselves are sealed with `<data_dir>/master.key` (`admin key create`), the same key-outside-database file second factors use. Repository hook secrets are digests and need no key. Resolution also uses `<data_dir>/intake-work/` as per-delivery scratch space for the repository fetches it makes; it is emptied at startup and never reused.

`--check` validates syntax, effective path shape and currently inspectable filesystem metadata. It does not prove future write access, reserve the directory or validate networking. For the server role it also requires `git` on `PATH` and loads every file the configuration names or the data directory holds (the master key, source destinations, runner policy, the GitHub App, webhook and sign-in files, the mail key, the worker bootstrap section), because a start refuses the same files before it opens the database; run it as the service account, which must own them. S3 files and what only the database can settle are judged at start. The worker role ends its `--check` line with a `runtime:` record of what the host would state (`kvm`, `nested`, the default executor and the capability bits such as `isolation.microvm`, plus the reason KVM is absent when it is); it opens `/dev/kvm` and creates and closes a throwaway VM to do so, starts nothing else and writes nothing. With no controller configured it describes the host with `isolation = "auto"` and no `[microvm]` section, so `isolation.microvm` appears only when a controller link and a usable `[microvm]` setup are configured. An `isolation = "microvm"` that cannot be met fails `--check` with the same error as startup. Actual startup creates missing directories and reports initialization failures.

### Email delivery

Verification links and email invitations ([admission](admission.md#email-identity-and-email-invitations)) are delivered through [Resend](https://resend.com)'s HTTP API, drained from a durable outbox by the controller's mail lane. Configure it in `[mail]` or in the environment of the controller; the environment wins key by key, so a container needs no configuration file for it:

| Key | Environment | Meaning |
|---|---|---|
| `api_key_file` | `SENTINEL_RESEND_API_KEY_FILE` | Absolute path to an owner-only regular file of at most 4 KiB holding the Resend API key (one trailing newline allowed). It is opened once without following a link and judged on the open handle — owned by the service user, no group or other access — like the master key and the GitHub secrets. There is deliberately no setting that takes the key itself: it is never in the configuration file, the environment, a log or an error. |
| `from` | `SENTINEL_EMAIL_FROM` | The sender: `ci@example.com` or `Sentinel <ci@example.com>` (a display name of at most 64 characters without `<>",;@:` or control characters; the address is normalized like every address). The domain must be verified in your Resend account. |

Both or neither: one without the other is a configuration error, and neither means no mail. The server role only: a worker's configuration with a `[mail]` section is refused. Delivery also needs `public_url` (links are built on it) and the master key (`admin key create`; it seals queued messages). Without a master key the controller starts, logs `mail_disabled` and queues nothing (the first-run wizard's test message still works, since it needs only the Resend key). A configuration that cannot work (an unreadable or malformed key file, a refused sender) stops the start with exit 2 and never echoes a value.

The destination is fixed: `POST https://api.resend.com/emails`. No setting changes the host, and the client follows no redirect, ignores proxy environment variables, checks the certificate against the bundled web PKI roots, and bounds a request to 5 s to connect and 15 s in all and a reply to 16 KiB. The request is JSON `{from, to, subject, html, text}` with `Authorization: Bearer <key>` and an `Idempotency-Key` of `sentinel-mail-<outbox id>`, so a retry after a lost reply never sends a second message (Resend honors a key for 24 hours; a verification message lives 24 hours). A subject is at most 200 characters without control characters and a body at most 32 KiB. Replies are classified by status: `2xx` delivered; `429`, `5xx`, `408`, a `409` for a request still in flight and any network failure are retried by the outbox with its backoff (60 s doubling to 15 min, at most 8 attempts, never past the message's expiry), waiting at least the `Retry-After` the service sent (at most one hour); `401`, and a `403` named `invalid_api_key`, `restricted_api_key`, `missing_api_key` or `validation_error` (a key or a sender domain the service will not accept), are the service's and not the message's: the row is left as it is, the lane sends nothing else and pauses with its backoff (1 s doubling to 60 s), logs `mail_degraded` with `cause=service` once, and delivers what is queued once the key or the sender is fixed (`mail_recovered`), as long as each message has not expired. Every other `4xx` (an invalid sender or recipient, `422`, a `403` with another name) is permanent for that message: it is given up with an audit row (`mail-abandoned`) and the person asks again. A store fault (an unreadable outbox, a failed write or purge) is logged the same way, once on entering (`mail_degraded` with `cause=store_read`, `store_write` or `maintenance`) and once on leaving it. The controller logs `mail_enabled`, `mail_settled`, `mail_abandoned`, `mail_degraded` and `mail_recovered` with the message's `mal_` identifier, never an address, a link or the key; a failure reason carries only the status and Resend's error name.

Without a Resend key and sender nothing is queued and a request that needs a link still succeeds. The operator mints links on the host (`sentinel admin account email-link`, `invite create --email`, `account email-verify`), and `sentinel admin mail status` reports whether the controller delivers mail and the outbox's counts ([admission](admission.md#email-identity-and-email-invitations)).

### Domain auto-join

`SENTINEL_AUTO_JOIN_DOMAINS` (environment of the controller only; no configuration-file key) lets the operator say which mail domains belong to which **app-created** organization. A person whose **verified** address is in a listed domain joins that organization automatically ([admission](admission.md#domain-auto-join)). It is trusted because the operator set it: there is no DNS proof.

```
SENTINEL_AUTO_JOIN_DOMAINS="example.com=engineering, example.org, bücher.example=books"
```

- Entries are separated by commas or white space; each is `domain=organization` or a bare `domain`, which names the organization after the domain with every dot a hyphen (`example.org` is `example-org`). The organization name is a namespace slug: lower case letters, digits and hyphens, at most 63, no hyphen at either end. Several domains may name one organization; a name *derived* from a bare domain may not be shared with a different domain (`a.b.example` and `a-b.example` would both derive `a-b-example`), so the later entry is dropped.
- A domain is compared exactly, in one canonical form (lower case, IDN in punycode): `Example.COM` is `example.com`; `mail.example.com`, `example.com.evil.io` and `evilexample.com` are other domains, and so is a homograph spelling. No wildcard, no suffix and no subdomain rule exists; list each domain you mean.
- The controller reads the setting at start. A malformed entry (bad shape, invalid domain or name, a domain listed twice, a collision, or past 1,024 entries) is **dropped alone** and logged as `auto_join_entry_ignored` with its 1-based position and a fixed reason, never its text; the controller still starts. A rule whose organization already exists but is GitHub-backed, is a personal namespace or is suspended is dropped the same way as `auto_join_entry_refused`. `auto_join_domains` reports how many rules stand.
- The rules in force are recorded in the database at each start, replacing the previous run's. Removing a domain stops **new** joins and removes nobody; restarting changes nobody's access. A person is checked against the rules at their first sign-in and again at the next one after the list actually changed (a restart with the same list changes nothing), so a new entry reaches people who already signed in at their next sign-in.
- A member an administrator removed stays removed: the removal is recorded and domain auto-join skips that person for that organization from then on ([admission](admission.md#domain-auto-join)). Add them back explicitly to restore access.
- A value that is not valid Unicode (possible on Linux) stops the controller at start with an error that names the variable and never echoes the value; unset means no rules.
- Only the controller reads it; a worker ignores it.

### Runner classes

`<data_dir>/runner-classes.json` states which GitHub Actions runner classes this deployment serves
([plan 16.10](../plan.md#1610-github-actions-runner-mode), [sources](sources.md#workflow-jobs)):

```json
{
  "classes": ["sentinel-4vcpu-ubuntu-2404", "sentinel-16vcpu-ubuntu-2404-arm"],
  "runner_group_id": 1,
  "idle_ms": 120000,
  "reconcile_ms": 60000
}
```

- Each entry is a **label**, exactly as a workflow's `runs-on:` names it:
  `sentinel-<n>vcpu-ubuntu-2404`, `sentinel-<n>vcpu-windows-2025` or
  `sentinel-<n>vcpu-ubuntu-2404-arm`, with `n` from 1 to 128 and no leading zero. The memory and
  disk behind a class are the ones the worker that serves it runs, not a setting.
- At most 32 classes; a duplicate or a malformed entry refuses the whole file, and the controller
  does not start (`cannot load runner class policy`). The file names no host, no credential and no
  address, so it is safe to keep beside `source-destinations.json`.
- **Absent, the deployment serves no class**, and every queued job whose labels name a Sentinel class
  is refused `failed:runner_class_unavailable` with an audit row ([intake](intake.md#runner-mode-jobs)).
  That is the honest default: a deployment has to say what it can run, and a job is never quietly
  placed somewhere else.
- The classes are read at start and reported by `GET /tenants/{slug}/runner-mode`, which is where a
  tenant reads what its workflows may name ([API](api.md#routes)).
- `runner_group_id` is the runner group an organization's runners register in (GitHub's default
  group is `1`); a repository registration, which is what a personal namespace uses, has none.
  `idle_ms` is how long a runner may sit without a job before it is de-registered and its sandbox
  destroyed (1 s to 24 h), and `reconcile_ms` is how often the pass reads GitHub's own queue for
  lost `queued` deliveries (5 s to 24 h). All three are optional and default to the values above, so
  a file written before they existed loads unchanged.
- **A worker serves a class only by naming its label** among its profile labels (`labels` in the
  worker's configuration, e.g. `sentinel-4vcpu-ubuntu-2404`). The deployment states what it can
  serve; each machine states what it can run, and a runner is never offered to a worker that did
  not claim the class ([worker protocol](protocol.md)).
- Every class reserves 1,000 millicores of CPU and 2 GiB of memory per vCPU when the scheduler
  leases a worker's capacity. The sandbox itself gets what
  the class names; the reservation is what stops a worker being handed more runners than it has
  room for ([intake](intake.md#demand-provisioning-and-reconciliation)).

### Runner image

A worker serves runner mode only when it states the image it starts runners from, under `[runner]` in
its own configuration:

```toml
[runner]
image = "ghcr.io/rusticstack/sentinel-runner@sha256:0f2c…"
actions_address = "10.0.2.2"
```

- **The reference must be pinned by digest.** A tag — even one that looks immutable — is refused with
  `runner.image must be pinned by digest, as in ghcr.io/owner/runner@sha256:<64 hex>`, because this
  image is the code a job's steps run under and the same tag is a different image tomorrow. The image
  itself and its `actions/runner` version are [runner mode](runner-mode.md#the-runner-image-and-its-update-policy)'s,
  and the images with toolchains are [runner images](runner-images.md).
- **A worker without the section starts no runner**: it declines every runner offer, so the controller
  places none on it and the class's demand waits for a worker that states one. That is the default, and
  the honest one — a worker that cannot start a runner should not be holding its capacity.
- **The worker must grant egress.** A runner registers with GitHub and fetches its job from it, so a
  sandbox with no network can never come online; `[runner]` beside `job_network = "none"` is refused
  with `runner mode needs the network: [runner] requires job_network = "egress"` when the file is
  loaded, before any lease could be spent on a runner that could not start
  ([runner mode](runner-mode.md#egress-without-a-route-to-the-host)).
- The image carries the entry point at `/usr/local/bin/sentinel-runner`: it reads one line of the
  job's just-in-time configuration from standard input and execs the runner with `--jitconfig`, the
  one form the runner accepts it in. The value is therefore that one process's argument inside the
  sandbox and nowhere on the worker's side — never an environment value, never a file the worker
  writes, never a log — and the settings the runner derives from it stay in the container's own layer
  ([runner mode](runner-mode.md#the-configuration-is-a-credential)).
- **`actions_address` is where a sandbox reaches this worker's cache and artifact endpoint**
  ([cache and artifacts](actions-cache.md#operating-it)): the host address as the sandbox's network
  spells it, an IPv4 address, refused as `runner.actions_address must be an IPv4 address, as in
  10.0.2.2` otherwise. It is required for a worker to serve a runner: a worker that states the image
  and no address declines every lease, because its runners' `actions/cache` and `upload-artifact`
  traffic would otherwise land in GitHub's storage.
- **`sandbox` is what a runner runs in**: `"container"` (the default) is the rootless container above;
  `"microvm"` is one Firecracker guest per lease, booted from a runner guest image
  ([runner mode](runner-mode.md#a-runner-in-a-microvm)), so `container:` jobs, `services:` and Docker
  actions have a Docker daemon of their own inside the guest. Any other value is refused as
  `runner.sandbox must be "container" or "microvm"`, and `"microvm"` without the
  [`[microvm]`](#configuration-contract) section as `runner.sandbox = "microvm" needs the [microvm] section`.
  A worker whose microVM setup is present but did not pass its check at start logs
  `runner_microvm_unavailable` and declines every runner offer, because a runner registered at GitHub
  with nothing to boot it in would never come online. With `"microvm"`, `image` names the runner guest
  image rather than the container one.
- These keys apply to the worker role only; `[runner]` beside the server role's configuration is
  refused. An older worker refuses them as unknown rather than ignoring them.

### Remote cache

`[remote_cache] enabled = true` (the default) makes the two halves line up: the controller keeps objects workers offer under `<data_dir>/remote-cache`, and a worker fetches, offers and resumes objects over its bulk connection. Set it to `false` on either side to make every remote lookup a local miss — a worker then never asks and never offers, and a controller without the section serves nothing (`denied`). A local cache hit never touches the link in any configuration.

## Run the processes

On Linux, use independent terminals and writable absolute paths:

```sh
./target/release/sentinel server --data-dir "$PWD/data/controller" --check
./target/release/sentinel worker --data-dir "$PWD/data/worker" --check
```

Start the controller in one terminal:

```sh
./target/release/sentinel server --data-dir "$PWD/data/controller"
```

Start the worker in another:

```sh
./target/release/sentinel worker --data-dir "$PWD/data/worker"
```

Alternatively use `--config examples/server.toml` or `--config examples/worker.toml`, overriding `--data-dir` for a development account. The server process never starts the worker process. The server listens for workers on `listen` and logs `link_listening` with the address and the fingerprint workers pin, and answers the [API](api.md) on `api_listen` (`api_listening`); a worker with `controller`/`controller_fingerprint` configured connects, and reconnects with back-off thereafter. See [workers](workers.md). The worker runs jobs only with rootless Podman on cgroup v2 available to its account ([development](development.md#linux-executor-work)); it logs `executor_ready` with the runtime, or `executor_unavailable` with the cause, and then takes no work and tries again until it is ready.

## Host-local administration

`sentinel admin` acts on the controller's own host, against `<data_dir>/metadata.sqlite`. Its authority is filesystem access to that database, not a session, and it is built into the Linux `server` binary only.

```sh
printf '%s' "$OPERATOR_PASSWORD" | ./target/release/sentinel admin bootstrap     --data-dir "$PWD/data/controller" --username root --display-name "Root Operator"
./target/release/sentinel admin status --data-dir "$PWD/data/controller"
printf '%s' "$NEW_PASSWORD" | ./target/release/sentinel admin recover     --data-dir "$PWD/data/controller" --username root
```

### First-run setup without a shell

A controller that starts while no super admin exists is in **setup mode**: it mints a one-time setup token and shows it only on the host, as a `0600` file `<data_dir>/setup-token` and one `setup_required` log line (the one place a credential is logged, by design; it expires in an hour and dies with setup). The web interface offers its first-run wizard while `GET /api/v1/setup` says `{"open":true}`, and the wizard asks for that token. `sentinel admin bootstrap` above stays available and closes the same latch; whichever finishes first wins and the other is refused. Nothing in setup is configuration: the choices (registration policy, `tenant_creation`, instance name and base URL, first organization) are stored in the database and audited, and the controller's `public_url` remains what links and the OAuth issuer are built on. Run an open-setup controller behind the reverse proxy only when its console is not shared; [admission](admission.md#first-run-setup) has the brute-force bounds.

Scoped, expiring API credentials are provisioned the same way, and the secret is the only thing written to stdout:

```sh
./target/release/sentinel admin token issue --data-dir "$PWD/data/controller" \
    --user root --name "laptop cli" --scope read,run --expires-in 7d > credential
./target/release/sentinel admin token list --data-dir "$PWD/data/controller" --user root
./target/release/sentinel admin token revoke --data-dir "$PWD/data/controller" --id tok_...
```

Passwords are read from standard input only; no subcommand accepts one in argv, and a terminal stdin is refused. `bootstrap` creates the database if needed and is refused once any active super admin exists; `status` and `recover` refuse a path with no database rather than creating an empty one. Exit code 2 covers every refusal. Linked external sign-in identities are inspected with `admin identity list` and removed with `admin identity unlink`; linking itself only follows a verified provider sign-in. `admin policy`, `admin invite` and `admin account` show and change the deployment's admission policy, issue and revoke one-time invitations, decide pending applications, suspend accounts and name platform administrators. `admin key create` writes the owner-only `<data_dir>/master.key` that seals second-factor seeds, secrets and source credentials, and `admin key rotate|reseal` rotate it and re-encrypt under the active key so old keys can be retired ([sealed storage](sealed-storage.md)); the server refuses to start when sealed values exist and that key is missing or does not match; `admin mfa status|enroll|confirm|codes|disable` inspect an account's second factor, enroll an authenticator app from the host (the `otpauth://` URI and the recovery codes each go to stdout once; needs `master.key`), replace recovery codes and remove the factor, and `admin session` lists and revokes sessions ([step-up](step-up.md)); there is deliberately no host-local identity *link*, and `admin recover` is the host-local password change. `admin backup create|list|verify|prune` and `admin restore` take, check and restore backups ([backup](backup.md)); `admin upgrade check` reports what starting a new release on the data directory would do, without migrating it ([upgrades](upgrades.md)); `admin diagnostics [--integrity]` prints the sanitized diagnostic bundle of the data directory, read-only ([monitoring](monitoring.md)); a new release's `admin` command migrates the database like its server would, after the same pre-migration copy; `admin tenant` creates, suspends and reactivates a namespace and `admin tenant quota|storage` shows and sets its storage quota and retention, or a repository's ([retention](retention.md)); `admin pool` registers pools and grants shared ones to tenants; `admin worker` issues one-time enrollments, lists and revokes workers; `admin source create|bind|show|revoke|hook-token|refresh-installation|bind-installation|remove-installation|github-backing` binds repositories to approved remotes with sealed credentials, issues the repository's intake hook secret and manages GitHub App installations ([sources](sources.md), [intake](intake.md)); `admin intake list|purge` shows and retires durable event deliveries; `admin logs --attempt att_… [--follow]` prints an attempt's log from `<data_dir>/logs` ([logs](logs.md)); `admin cancel --job job_…|--run run_…` records cancellation ([cancellation](cancellation.md)). Admin commands open the database directly, so they run beside a **stopped** server — one controller owns the database; while it runs, use the [API](api.md) and `sentinel api …` instead. See [local authentication](local-authentication.md), [API credentials](api-credentials.md) [GitHub sign-in](github-sign-in.md) and [admission](admission.md), [step-up](step-up.md), [tenancy](tenancy.md) and [workers](workers.md).

## Shutdown and output

- Ctrl+C / `SIGINT`, service-manager `SIGTERM`, and `SIGHUP` request a clean exit. SIGHUP is **shutdown**, not configuration reload.
- A handler is registered before directory initialization. A capacity-one notification channel retains a shutdown request during startup and coalesces repeated requests; the main thread blocks without polling while idle.
- Structured startup and lifecycle diagnostics go to stderr. Help, version and successful `--check` output go to stdout. Bootstrap CLI/configuration errors remain plaintext.
- The main thread closes the bounded I/O/CPU lanes (one second per lane) and drains internal diagnostics (500 ms). Incomplete lane shutdown or diagnostic sink failure returns exit code 1. The server then closes worker sessions and stops the dispatcher (2 s) and drains the metadata store (5 s; a stall is reported and exits 1, and the store keeps database ownership until the process exits). The worker closes its session from the shutdown thread, so no heartbeat has to elapse. The worker tears its attempts down (up to 20 s) and hands waiting offers back; leases and offers are rows the next start reconciles.
- Data directories and existing contents survive shutdown. Uncatchable termination such as SIGKILL cannot run cleanup.

| Exit code | Meaning |
|---|---|
| `0` | Help/version/check succeeded, or requested lifecycle shutdown completed |
| `1` | Runtime initialization, bootstrap task deadline, lifecycle failure or incomplete diagnostic drain |
| `2` | CLI usage error, unavailable role, or invalid/unreadable configuration |

## Verification

The integration tests invoke the actual executable. On Linux with role features, they check configuration precedence, no-write checks, malformed/oversized input, path validation, and each enabled role's initialization/clean exit under all three supported signals. They use temporary directories and bounded waits; Linux tests require the standard `kill` command and need no Podman, GitHub, root or network services. Run them with the `test-*` aliases on the verification VPS ([development](development.md#where-tests-run)); only `test-cli` applies to non-Linux builds. See [Rust foundation](rust-foundation.md) for the cross-target build contract and dependency boundaries.
