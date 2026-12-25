# Deployment

How the controller runs on a machine, and what is around it. [Onboarding](onboarding.md) is the shortest way to a first run; [workers](workers.md) is about the machines that run jobs.

## Install the controller

The server package has everything: the controller, the web interface with the Node that runs it, and the packages of the workers it hands out. Unpack it and run the program in it:

```sh
sudo sentinel-*/bin/sentinel server install --public-url https://ci.example.com
```

It needs Linux on x86_64 or arm64 with systemd and glibc 2.39 or newer, `git` and an SSH client. It checks all of that, and that ports 7080, 3000 and 7443 are free, before it changes anything. Then it makes two accounts without a login, places the release, writes the configuration and two services, starts them, and says what is left to do. If any of it fails, everything it made is removed again. Exit status 0 is done, 1 failed and undone, 2 refused with nothing changed.

| Option | |
|---|---|
| `--public-url URL` | The address people and machines will use, without a path |
| `--listen ADDRESS` | Where workers connect; `0.0.0.0:7443` by default. One address of a private network keeps the port off the internet ([workers](workers.md#only-on-a-private-network)) |
| `--caddy` | Sets Caddy up in front. It gets the certificate by itself, once the name leads to the machine and ports 80 and 443 are open. What Caddy serves already stays |
| `--with-packages` | Installs what is missing, Caddy included, with the distribution's package manager |

### What is on the machine

| Path | Contents |
|---|---|
| `/opt/sentinel` | Releases (`current`, `previous`), and the record of what the installer made |
| `/etc/sentinel/server.toml` | The [configuration](configuration.md) |
| `/etc/sentinel/proxy/` | The configuration of a reverse proxy for this site, for Caddy and for nginx |
| `/var/lib/sentinel` | Database, `master.key`, logs, artifacts; readable to the account `sentinel` alone |
| `/usr/local/bin/sentinel` | The command, for [administration](cli.md#host-administration) |
| `sentinel-server.service`, `sentinel-web.service` | The controller and the web interface; change them with `systemctl edit` |

The web interface parses what strangers send, so it has an account of its own, `sentinel-web`, which can read neither the database nor the key. Both services run without privileges, with a read-only file system and a filter on system calls; `MemoryMax=` and `TasksMax=` in them are starting points, not measurements. `systemctl status sentinel-server` shows whether the controller serves, or what it is doing before that.

### Upgrade

Unpack the new package and run the program in it:

```sh
sudo sentinel-*/bin/sentinel server upgrade
```

It asks the new release whether it can work with the configuration and the database, switches, and waits until both services answer. The controller copies the database before it migrates it. A release that does not come up is taken back by itself, with the database as it was. Upgrade the workers afterwards ([workers](workers.md#upgrade)); [upgrades](upgrades.md) has the details.

`sudo sentinel server rollback` returns to the release before. If that one cannot read the database any more, it says so; `--discard-changes` then puts the copy from before the upgrade back, and what happened since is lost.

### Remove

```sh
sudo sentinel server uninstall --keep-data     # or --delete-data
```

This removes the services, the accounts, the files and what `--caddy` added. With `--keep-data` the data directory stays, readable to root, and a later installation takes it over. That is also how a controller moves: restore a [backup](backup.md) into an empty `/var/lib/sentinel` on the new machine, then install.

### By hand

[`examples/sentinel-server.service`](../examples/sentinel-server.service) and [`sentinel-web.service`](../examples/sentinel-web.service) are the units the installer writes; their headers have the commands that make the accounts. `scripts/release/check-server-unit.sh` checks the first one: systemd accepts it, `systemd-analyze security` scores it no worse than 1.5, and a copy of it starts and stops cleanly in the calling user's systemd.

## The shipped examples

Every file is in [`examples/`](../examples/). "Not run" means the file is checked by parsing only; the details are in the section each row links.

| Shape | Files | Section | Recorded check |
|---|---|---|---|
| Controller under systemd | `sentinel-server.service`, `server.toml` | [installation](#install-the-controller) | `crates/sentinel/tests/server_install`, in containers with a stand-in for systemd; `scripts/release/check-server-unit.sh` for the unit |
| Worker under systemd (system or user unit) | `sentinel-worker.service`, `worker.toml` | [worker unit](#a-worker-as-a-systemd-service) | `scripts/release/check-worker-unit.sh` |
| Web interface under systemd | `sentinel-web.service` | [web interface](web-ui.md#running-it) | `systemd-analyze verify` and a start in a user instance on `kvm-host`, where it served pages from a live controller; the start as its own account not run |
| Controller container (Compose or Quadlet) | `Containerfile.server`, `server-container.toml`, `compose.server.yaml`, `sentinel-server.container`, `sentinel-data.volume` | [controller container](#the-controller) | Image built and started with rootless Podman; Compose rendered offline; Quadlet generated, not started ([details](#what-was-verified)) |
| Web container (Compose profile `web`, or Quadlet) | `Containerfile.web`, the `web` service of `compose.server.yaml`, `sentinel-web.container`, `sentinel.network` | [web container](#the-web-interface) | Image built and run with rootless Podman; Compose health and SIGTERM verified ([details](#what-was-verified)) |
| Worker container | `Containerfile.worker`, `compose.worker.yaml` | [worker container](#a-worker) | Image started under `--privileged` ([details](#what-was-verified)) |
| TLS reverse proxy | `sentinel.nginx.conf`, `Caddyfile` | [proxy](#tls-and-a-reverse-proxy) | Both validated and exercised against a stand-in upstream; the `sentinel-web` hop not run ([details](#verification)) |
| Generic Git hook | `hooks/post-receive` | [fully local operation](#fully-local-operation) | `scripts/release/check-local-mode.sh` |

## Release packages

What a release contains, how to build it on each architecture, how to verify a download, the digest manifest, reproducibility and the dependency and license inventory are in [releasing](releasing.md).

## A worker as a systemd service

The [installer](workers.md) makes the account, writes the unit and starts it. This section is for whoever builds machines without it: [`examples/sentinel-worker.service`](../examples/sentinel-worker.service) is the unit it writes, and its header has the commands that make the account. The unit runs `sentinel worker` under its own `sentinel-worker` account and `/var/lib/sentinel-worker` and shares nothing with the controller: a worker machine has no database and no master key, and a job that escapes its container reaches an account with neither.

The account is unprivileged and the unit **refuses to run as root**: a first `ExecStartPre` exits with status 2 (never retried) when the effective user id is 0, whatever `User=` was edited to. Rootless Podman needs from the account:

- **Subordinate ids** that overlap no other account (`/etc/subuid`, `/etc/subgid`), and the setuid `newuidmap`/`newgidmap` helpers (package `uidmap`).
- **A user manager** (`user@<uid>.service`), started by `loginctl enable-linger`. Job limits are enforced by a systemd user scope per job that the executor creates over the account's user bus; without it the unit's second `ExecStartPre` refuses to start (status 1, retried: at boot the manager may still be coming up).
- **`/dev/kvm`** for microVMs, on a machine that has it: add the account to the group that owns the device.

The home directory is the data directory on purpose: Podman keeps its images and containers under `~/.local/share/containers`, so one writable tree (`StateDirectory=sentinel-worker`) holds everything and `ProtectHome=read-only` needs no exception.

What the unit sets:

- **Ordering.** After `network-online.target` and the account's user manager; a worker redials with back-off until the controller answers. On the controller's own machine add `After=sentinel-server.service` in a drop-in.
- **Readiness.** `Type=notify`: the unit is started when the worker can run jobs, whether or not its controller answers, and `systemctl status` shows how the link stands.
- **Restart.** As the controller: `Restart=on-failure` after two seconds, status 2 (a configuration error) and 3 (the controller no longer knows this worker) not retried, five starts in five minutes stop the unit. `TimeoutStopSec=60s` covers a drain (attempts handed back, sessions closed in 2 s, store drained in 5 s).
- **Limits.** `MemoryMax=2G`, `TasksMax=4096`, `LimitNOFILE=65536`, `LimitCORE=0`: starting points for the worker process, and its `git` and `podman` clients. **Jobs are not in this cgroup**: each runs in a user scope under `user@<uid>.service`, limited by its own job resources and by the limits set for the worker on the controller. To cap the account as a whole, set `CPUQuota=`, `MemoryMax=` and `TasksMax=` on `user-<uid>.slice` with `systemctl set-property`.
- **Sandbox.** Weaker than the controller's, on purpose. Left on: `ProtectSystem=strict` (state directory and `/run/user/<uid>` writable), `ProtectHome=read-only` (`yes` would hide `/run/user`), private `/tmp`, private mounts, `RemoveIPC`, `DevicePolicy=closed` allowing only `/dev/fuse` (fuse-overlayfs), `/dev/net/tun` (pasta, `job_network = "egress"`) and `/dev/kvm`, and a capability bounding set of `CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_SYS_ADMIN`. Left out: `NoNewPrivileges` (it disables the setuid helpers), `PrivateDevices`, the `Protect*` kernel switches and `RestrictNamespaces` (rootless Podman is built on user and mount namespaces), and every seccomp-based directive (`SystemCallFilter`, `MemoryDenyWriteExecute`, `RestrictAddressFamilies`): the filter would be inherited by every job process through conmon. `TMPDIR` is `/var/lib/sentinel-worker/tmp`, so image layers are staged on the data disk. `scripts/release/check-worker-unit.sh` fails if `systemd-analyze security` scores the unit worse than 7.0.

The unit has been checked by `systemd-analyze verify` and `security` only; they have not been installed and started on a host. The sandbox itself was exercised as a transient system service with the unit's account switch, capability bounding set, `ProtectSystem=strict`, `ProtectHome=read-only`, private `/tmp` and mounts, `RemoveIPC`, device policy and caps and the user manager's `XDG_RUNTIME_DIR` and bus: rootless Podman 5.7.0 on systemd 259 started a container with `--memory` and `--cpus` limits through the account's user scope and exited 0. One thing the probe taught: `PrivateTmp=yes` hides `/var/tmp`, so a `ReadWritePaths=` or data directory under `/tmp` or `/var/tmp` fails with status 226/NAMESPACE; keep the data directory elsewhere (the default `/var/lib/sentinel-worker` is).

### A user unit instead

Where a system unit and a drop-in are unwelcome, the same file runs in the account's own manager, which lingering keeps up without a login. Copy the unit to `~sentinel-worker/.config/systemd/user/sentinel-worker.service` and delete what a user instance cannot apply: `User=`, `Group=`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `DevicePolicy=` and `DeviceAllow=`. The two `ExecStartPre` lines still work (a user instance never runs as root and always has its bus). Set `WantedBy=default.target`. The `StateDirectory=` of a user instance is below `~/.local/state`, so pass that `--data-dir` and `TMPDIR`, or keep `/var/lib/sentinel-worker` if the account owns it. **Also delete `ProtectSystem=`, `ProtectHome=`, `PrivateTmp=` and `PrivateMounts=`:** a user instance builds a mount namespace inside an unprivileged user namespace of its own, and the setuid `newuidmap` helper refuses to write id maps from there, so any one of them makes Podman fail with `cannot clone: Operation not permitted` (measured with Podman 5.7.0 on systemd 259). A user unit is therefore less sandboxed than the system unit. Then, as the account with `XDG_RUNTIME_DIR=/run/user/<uid>` set:

```sh
systemctl --user daemon-reload
systemctl --user enable --now sentinel-worker
```

`loginctl enable-linger` is what makes it start at boot and survive logouts. `check-worker-unit.sh` builds exactly this copy and starts it.

### Checking the unit

```sh
scripts/release/check-worker-unit.sh <path to a --features worker binary>
```

as the unprivileged worker account (or any unprivileged user) with a user systemd instance. The script refuses root. It runs `systemd-analyze verify` on the unit (nothing may be reported about it), requires `systemd-analyze security --offline=true` to score it no worse than 7.0 overall, starts a user-instance copy that keeps every sandbox directive a user instance can apply (only the account, the unit name, the paths, the capability and device directives, and `ReadWritePaths=%t` differ) and requires `sentinel worker --check` to report `worker configuration valid`. When rootless Podman answers for the account it also starts the worker proper, from a copy without `ProtectSystem`, `ProtectHome`, `PrivateTmp` and `PrivateMounts` (see the user unit above), against an address nothing listens on, with Podman's storage, runtime and temporary directories pointed into the test's state directory, and requires the `executor_ready` event and a `SIGTERM` stop that is a clean exit. It writes only below `~/.local/state/sentinel-worker-unit-check` and removes it.

## Container examples

The controller and worker examples start from the unpacked release package (so the image holds the verified binary, [releasing](releasing.md)) and ship inside it: `Containerfile.server`, `server-container.toml` and `compose.server.yaml` in the server package, `Containerfile.worker` and `compose.worker.yaml` in the worker package. The web interface example, `Containerfile.web`, ships in the server package too but builds from the source tag ([below](#the-web-interface)). They are Podman-first; the Compose files use only keys that `podman compose` and `docker compose` share. There is no published image: building one from the verified package (or, for the web interface, from the tagged source) is the supported path.

**Base image.** The binary links glibc dynamically and, as built on the reference builder, needs glibc 2.39 or newer (`objdump -T` on your binary shows the symbol versions; read it again for your build). The default `BASE` is `docker.io/library/ubuntu:26.04`; pass `--build-arg BASE=…` for another image whose glibc is at least that of the machine that built the package. Build the controller image with `--format docker` so it keeps its `HEALTHCHECK` (the OCI format drops it).

### The controller

```sh
tar -xzf sentinel-<version>-<arch>-linux-server.tar.gz && cd sentinel-*/
podman build --format docker -f examples/Containerfile.server -t localhost/sentinel-server:<version> .
cp examples/server-container.toml examples/compose.server.yaml .
export SENTINEL_VERSION=<version>
podman compose -f compose.server.yaml up -d
```

The image runs as `sentinel` (uid 10001) with `/var/lib/sentinel` as its only writable path: a volume holding the database and `master.key`, which the first start makes and which must be backed up separately from the database ([backup](backup.md)). `podman compose -f compose.server.yaml exec server sentinel admin …` administers it while it runs. The Compose file adds a read-only root, a 64 MiB `/tmp`, no capabilities, `no-new-privileges`, `pids_limit` 4096 and `mem_limit` 4 GiB, publishes the API (7080) and the worker link (7443) on the **host's loopback only**, and mounts `server-container.toml` read-only. That configuration binds both listeners on `0.0.0.0` because a published port arrives on the container's interface; what protects them is the published address. Change `127.0.0.1:` in `ports` to a private address only when workers on other machines must reach 7443, and never publish 7080 beyond the reverse proxy ([TLS](#tls-and-a-reverse-proxy)).

- **Secrets.** Files the controller reads as secrets (GitHub App key, sign-in client secret, mail credentials, `github-webhook.json`) must be owned by uid 10001 with mode `0600`, which a bind mount from a rootless host cannot give. Keep them on the data volume, write them through a throwaway container of the same image (`podman run --rm --entrypoint /bin/sh -v <volume>:/var/lib/sentinel:U …`, `umask 077`; `:U` hands the volume to the image's user) and name them in the configuration by their in-container path.
- **Health.** The image's `HEALTHCHECK` asks `GET /api/v1/health` over loopback with bash's `/dev/tcp` (the image has no `curl`); `podman healthcheck run <container>` runs it by hand.
- **Stopping.** `SIGTERM` is the stop signal and `stop_grace_period` is 30 s, longer than a stop of the controller takes.
- **`trusted_proxies`.** The controller sees the peer address of the container network, not the proxy's host address. With a proxy on the host list the network's gateway (`podman network inspect`); with a proxy container list its network. The shipped `server-container.toml` lists the fixed address of the [web container](#the-web-interface). At the default (loopback only) every client behind the container network shares one rate-limit allowance.
- **Quadlet.** [`examples/sentinel-server.container`](../examples/sentinel-server.container) and [`sentinel-data.volume`](../examples/sentinel-data.volume) run the same image and settings as a systemd service managed by Podman (copy them to `~/.config/containers/systemd/` for a rootless account, `/etc/containers/systemd/` for system scope, copy `sentinel.network` with them (the controller joins it so that the web container can reach it, [below](#the-web-interface)), put `server-container.toml` at `~/.config/sentinel/`, then `systemctl --user daemon-reload` and start `sentinel-server.service`). The unit restarts on failure and stops with `SIGTERM`; the image tag in `Image=` is the version you built. Use the Quadlet where a unit file is preferred over Compose, the [installation](#install-the-controller) where no container is needed.
- **Workers stay on the host.** The controller needs nothing from the host kernel, so it fits a container. A worker runs jobs in rootless Podman containers or Firecracker microVMs, which need user namespaces with subordinate ids, delegated cgroups and, for microVMs, `/dev/kvm`; inside a container that means [`privileged`](#a-worker) and no egress jobs or microVMs. The [worker container](#a-worker) is a measured fallback, not the recommended deployment: install workers with [the unit](#a-worker-as-a-systemd-service).
- **The web interface** has its own image and Compose service: [below](#the-web-interface).

### The web interface

`sentinel-web` ([web interface](web-ui.md)) has its own image, so it can run in the same Compose project as the controller. Unlike the controller and worker images it is **not built from an unpacked release package**: the packages carry no web sources, so [`Containerfile.web`](../examples/Containerfile.web) builds from the repository root at the release tag (the pnpm workspace lockfile lives there). Its integrity rests on `pnpm-lock.yaml` with `pnpm install --frozen-lockfile` (and the pnpm `minimumReleaseAge` rule in `pnpm-workspace.yaml`), not on a verified artifact.

```sh
git clone --branch v<version> <repository> && cd sentinel
podman build --format docker -f examples/Containerfile.web -t localhost/sentinel-web:<version> .
# in the unpacked server package, with the controller image built as above:
SENTINEL_VERSION=<version> podman compose -f compose.server.yaml --profile web up -d
```

- **Image.** Node 22.22.1 and Go 1.27.4 (exact tags pinned by digest in `ARG NODE` and `ARG GO`) and pnpm 12.15.0 (the `packageManager` of `web/package.json`) build the standalone server; the runtime stage holds only that directory, owned by root, and Node. The Go part is an executable for the architecture the image is built on, so build once per architecture. It runs as `sentinel-web` (uid 10003; 10001 is the controller, 10002 the worker). The `HEALTHCHECK` asks `GET /healthz` of the web process alone, since the controller has a check of its own; build with `--format docker` to keep it.
- **Compose service.** The `web` service is in the `web` profile, so `compose up` without `--profile web` still starts only the controller (the web image is not part of the package). It starts after the controller is healthy, holds no credential, volume, `env_file` or secret (it reads with the browser's own session), and has the controller's hardening: read-only root, 16 MiB `/tmp`, no capabilities, `no-new-privileges`, `pids_limit` 256, `mem_limit` 512m. The limits mirror the unit's `MemoryMax=512M` and are starting points, not measurements. Port 3000 is published on the **host's loopback only**; the reverse proxy on the host ([TLS](#tls-and-a-reverse-proxy)) sends pages to it and the controller's paths to port 7080, which the `server` service publishes on loopback.
- **`SENTINEL_API`** is `http://server:7080`, the controller on the Compose network. **`SENTINEL_CLIENT_IP_HEADER=x-forwarded-for`** is set because the shipped nginx and Caddy files overwrite that header; it is safe only while 3000 is reachable by the proxy alone, which the loopback publication guarantees. Do not publish 3000 on another address, or a client reaching it could choose its own rate-limit bucket.
- **Trusting both ways in.** The controller sees the reverse proxy on the host arrive from the network's gateway and the pages' reads from the web container. Neither is in the default `trusted_proxies` (loopback), so their `X-Forwarded-For` would be ignored and all clients would share one allowance ([client keys](api.md#client-keys-behind-a-reverse-proxy)). The Compose file therefore pins the project network (`10.89.77.0/24`), its gateway (`10.89.77.1`) and `web`'s address (`10.89.77.10`), and `server-container.toml` lists exactly those two addresses in `trusted_proxies`. They must change together if the subnet collides with a network of the host; `examples.rs` fails when they disagree.
- **Public origin.** The session cookie is `__Host-sentinel_session` (`Secure`, no `Domain`), so use one HTTPS origin, or `http://localhost` for a trial. Set the controller's `public_url` to the origin the reverse proxy serves ([configuration](configuration.md)); `sentinel-web` does not rewrite `Host`. Without `public_url` the OAuth issuer and the links the controller builds are `http://0.0.0.0:7080`, which no browser can use.
- **Quadlet.** [`sentinel-web.container`](../examples/sentinel-web.container) and [`sentinel.network`](../examples/sentinel.network) are the same service for Podman Quadlet. `sentinel-server.container` joins that network (`Network=sentinel.network`), so install the network file with it; the web unit requires `sentinel-server.service` and reaches the controller as `http://sentinel-server:7080`.

### A worker

A worker container carries its own rootless Podman, because jobs run in containers the worker's executor starts. That nesting needs more than the controller image does, and the example says so:

```sh
tar -xzf sentinel-<version>-<arch>-linux-worker.tar.gz && cd sentinel-*/
podman build -f examples/Containerfile.worker -t localhost/sentinel-worker:<version> .
cp examples/compose.worker.yaml . && export SENTINEL_VERSION=<version>
podman compose -f compose.worker.yaml run --rm -T worker worker enroll --controller-url https://ci.example.com \
  --config /var/lib/sentinel-worker/worker.toml --data-dir /var/lib/sentinel-worker < secret-file
podman compose -f compose.worker.yaml up -d
```

- **Run it from a rootless Podman account** with subordinate ids and `newuidmap`, as for [the unit](#a-worker-as-a-systemd-service). Inside the image the `sentinel-worker` user (uid 10002) has its own range, `20000:30000`, taken from the ids the outer user namespace has (a range above its 65,536 ids makes `newuidmap` fail).
- **`privileged: true` is required, and weaker than the unit.** Measured with Podman 5.7.0, crun and cgroup v2 (Ubuntu 26.04, kernel 7.0): with default options the executor reports `executor_unavailable` (`cannot set up namespace using "/usr/bin/newuidmap"`); `--cap-add=SYS_ADMIN` lets Podman start but every nested container fails (`crun: open /proc/sys/net/ipv4/ping_group_range: Read-only file system`) because the outer container masks `/proc/sys`; unmasking only `/proc/sys` fails on the `proc` mount; `--privileged` works. On rootless Podman that means all capabilities inside the account's user namespace, no seccomp filter and the host devices the account can open, never root on the host; but the outer container no longer confines what runs in it. Where a systemd unit can be used, it is the better-isolated choice.
- **Job networking is `none` only.** With the default network or `job_network = "egress"` the nested `pasta` fails (`Couldn't open network namespace … Permission denied`), so egress jobs do not run in this container.
- **Resource limits.** The nested Podman uses the `cgroupfs` manager with `cpu memory pids` delegated; it accepts `--memory` and `--cpus` (read back with `podman inspect`). Enforcement was inspected, not stress-tested.
- **No microVMs.** The Firecracker executor needs `/dev/kvm` and its files; on a KVM host install them from the x86_64 worker package ([releasing](releasing.md#microvm-assets)) and mount them into the container yourself, or use the unit.
- **Disk.** The data volume also holds Podman's images and containers (`.local/share/containers` below it), so it grows with pulled job images.

### What was verified

A server package built by `scripts/release/package.sh`, web interface and bundled Node included, was installed in an Ubuntu 24.04 container on `kvm-host` with `--caddy` and a stand-in for systemd: both services answered, the setup page was served, and uninstalling left nothing. The same under a real systemd, and Caddy obtaining a certificate, were not run.

On the reference host with the **release packages** built from this commit (`package.sh build` and `verify` clean): the unpacked server package started with a temporary data directory and a loopback port, answered `GET /api/v1/health` with 200 and stopped on `SIGTERM` with exit 0; `Containerfile.server` built from that package with rootless Podman 5.7.0, answered the health route through a published loopback port with the read-only, no-capability settings, passed `podman healthcheck run` and stopped with exit 0; Podman's Quadlet generator turned `sentinel-server.container` and `sentinel-data.volume` into services (a dry run; the unit was not started). Earlier, with images built from the **debug** binaries of the previous commit (Podman 5.7.0 rootless, Ubuntu 26.04 base): both images build. The controller image starts with the Compose file's read-only, capability and memory settings, answers `GET /api/v1/health` with 200 through the published loopback port, passes `podman healthcheck run`, and stops on `SIGTERM` with exit 0. `docker compose config` renders both Compose files (an offline check; no compose provider was started, so the Compose start is exercised through the equivalent `podman run` flags). The worker image passes `worker --check`, reports `executor_ready` (`cgroup_manager: cgroupfs`) under `--privileged`, stops with exit 0, and a nested `podman run --network none --memory 64m --cpus 0.5 --pids-limit 100` runs. Not run: a worker enrolled to a real controller executing a job, an arm64 image build, and a build from a real release package (`scripts/release/package.sh` now lists these files in each package; its `build` was not re-run, only `bash -n`).

The web interface's image was built on the KVM verification host with rootless Podman 5.7.0 and run read-only, without capabilities, as uid 10003 beside a fake controller and nginx with the shipped `sentinel.nginx.conf`: `podman healthcheck run` passed, pages, the Go routes and the controller's paths answered 200 over HTTPS, 4,753 pages in 20 s left the server at 322 MB, and `SIGTERM` stopped it within a second. Its memory and process limits, Compose and the Quadlet were not run with it. The evidence below is of the **previous** web interface, on reference-host in Wave 1 at commit `699d06de8d93` with rootless Podman 5.7.0: `Containerfile.web` built from the repository root with the pinned Node base image digest, `podman compose --profile web up` brought up controller and web containers, `/login` answered 200 after its redirect and `/api/v1/health` answered 200 through the web hop, `podman healthcheck run` passed, the hardened container shape matched the Compose file, `SIGTERM` stopped the web process both with and without `init`, the controller stopped on `SIGTERM`, and the Quadlet dry run generated the server and web services. Caveat: Docker Compose against the rootless Podman socket hit a first-start `conmon` race twice; starting the created containers manually succeeded, so the compose-provider ordering race is recorded but not yet root-caused. Not run: per-client rate limiting through nginx, live Quadlet services, and a public reverse-proxy deployment.
## TLS and a reverse proxy

Sentinel speaks plain HTTP on `api_listen` (loopback by default) and does not terminate TLS for browsers or CLIs: a reverse proxy does, for the **public origin**, and the controller's `public_url` is exactly that origin (`https://ci.example.com`, [configuration](configuration.md)). Two kinds of traffic exist and only one goes through the proxy:

| Traffic | Port | Through the proxy? |
|---|---|---|
| Browser, CLI, MCP, OAuth, GitHub webhooks | `api_listen` (7080) for the controller's paths, `sentinel-web` (3000) for pages | Yes: HTTPS to the proxy, HTTP to loopback |
| Worker link | `listen` (7443) | **No.** It is its own TLS (a self-signed certificate pinned by fingerprint). Open the port to your workers, or listen on a private network's address only ([workers](workers.md)); do not put an HTTP proxy in front of it |

[`examples/sentinel.nginx.conf`](../examples/sentinel.nginx.conf) and [`examples/Caddyfile`](../examples/Caddyfile) are complete, equivalent configurations for the layout the units use (both processes on the proxy's host). What they set, and why:

- **One origin, split by path.** `/api/v1/`, `/oauth/`, `/auth/github/`, `/.well-known/`, `/dl/`, `/mcp` and `/device` go to the controller, everything else to `sentinel-web`. The browser reads logs, follows runs and makes changes straight at the controller, so a proxy that sends everything to `sentinel-web` leaves the interface unable to sign anyone in.

- **TLS** 1.2 and 1.3 and HSTS, plus a redirect from port 80 (nginx) or automatic certificates (Caddy). The session cookie is `__Host-sentinel_session`, which browsers accept only over HTTPS (or from `localhost`).
- **`X-Forwarded-For` is overwritten, never appended** (`proxy_set_header X-Forwarded-For $remote_addr`, `header_up X-Forwarded-For {remote_host}`). The controller rate-limits unauthenticated requests per client and, **only for a peer in `trusted_proxies`**, takes the *last* `X-Forwarded-For` entry as the client; with the header overwritten that entry is the proxy's real peer, so a client cannot choose its own bucket. `sentinel-web` needs `SENTINEL_CLIENT_IP_HEADER=x-forwarded-for` for the same reason ([web interface](web-ui.md#client-addresses)).
- **Body limit 8 MiB.** The controller's largest body is an artifact upload chunk of 8 MiB (it enforces smaller limits on its other routes); the proxy limit only keeps oversized uploads off the controller.
- **Short upstream keep-alive.** The controller serves 64 connections in all and closes idle ones after 15 s, Node after 5 s; the proxy keeps few and lets go first.
- **Unbuffered, long reads** (`proxy_buffering off`, `proxy_read_timeout 1h`; Caddy `flush_interval -1`), so pages and log following arrive as they are written.
- **`X-Forwarded-Proto`** is set by the proxy, but the controller builds its URLs from `public_url`; a wrong `public_url` is the usual cause of an OAuth redirect to the wrong origin.

### `trusted_proxies`

Set it in `server.toml` to exactly the addresses the proxy connects from: at most 64 IPs or CIDR networks with zero host bits (`trusted_proxies = ["127.0.0.1", "10.89.0.0/24"]`). Absent means loopback only, which is right when the proxy or `sentinel-web` runs on the controller's host. A network wider than the proxy lets anything in it pick its own rate-limit bucket with `X-Forwarded-For`. A proxy on another host, or on a container network ([the controller container](#the-controller)), must be listed; if it is missing nothing breaks, all clients behind it merely share one allowance.

### Without the web interface

Leave the `sentinel-web` part out of the shipped file, so that only what the controller serves is forwarded: `/api/v1/`, `/oauth/`, `/.well-known/`, `/device`, `/auth/github/`, `/dl/` and `/mcp` (and, for generic OAuth clients under a path prefix, the host-root RFC 8414 / RFC 9728 locations listed in [configuration](configuration.md)).

### Verification

On the reference host with nginx stable and Caddy 2 in rootless Podman containers (host network, self-signed certificates, test ports instead of 80/443, `ci.example.com` resolved to loopback):

`nginx -t` and `caddy validate` accept the shipped files, and nginx was exercised with the web image ([above](#what-was-verified)). The following was recorded with the earlier files, which sent everything to `sentinel-web`:

- `nginx -t` and `caddy validate` accepted them unchanged.
- Against a request-echoing upstream standing in for `sentinel-web`: a client's `X-Forwarded-For: 6.6.6.6` and `X-Forwarded-Proto: spoof` reach the upstream as `['127.0.0.1']` and `https` on both proxies; nginx redirects HTTP to HTTPS (301) and sends HSTS (Caddy sends HSTS). On `kvm-host`, against the same kind of upstream, an upload chunk of exactly 8 MiB passes and one byte more is refused with 413, on both.
- With nginx pointed at the controller container's `api_listen`: `GET /api/v1/health` through the proxy returns 200 and the webhook requests in the next section behave as described.

Not run: the `sentinel-web` hop (the web interface is being replaced), Caddy's certificate issuance from a public CA, HTTP/3, and a proxy on a different host than the controller.

## GitHub ingress

GitHub reaches Sentinel in two places, both on the public origin: the **App webhook**, `POST /api/v1/hooks/github`, and the **OAuth callback**, `{public_url}/auth/github/callback`, for sign-in ([GitHub sign-in](github-sign-in.md)). Both need the controller reachable from GitHub over HTTPS at `public_url`; neither works on a loopback-only deployment.

1. Put the controller behind the proxy above and set `public_url`.
2. Choose the webhook secret (16 to 256 printable ASCII bytes) and store it **owner-only** as `<data_dir>/github-webhook.json`, `{"secret": "…"}`. Without the file the route answers `not_found`. Restart the controller (it reads the file at start). Use the same secret as the GitHub App's webhook secret.
3. In the GitHub App's settings set the webhook URL to `https://ci.example.com/api/v1/hooks/github`, content type `application/json`, and subscribe to `push`, `pull_request` and the control events that [intake](intake.md) and [checks](checks.md) list. The App id and key for source access and Checks are `<data_dir>/github-app.json` ([configuration](configuration.md)).
4. Redeliver the `ping` from the App's *Advanced* tab: `200 {"pong":true}` means path, secret and signature are right.

The route enforces, independent of the proxy: HMAC-SHA256 over the **raw body** in `X-Hub-Signature-256` (so the proxy must not rewrite request bodies), `X-GitHub-Delivery` deduplication (a redelivery with the same body returns the recorded outcome; the same id with another body is a conflict), a 4 MiB limit, and a `202` only once the event is durably recorded. The proxy need not allowlist GitHub's addresses for correctness, because an unsigned request is a `401`; allowlisting only reduces noise.

Verified through the nginx configuration above in front of the controller container: a correctly signed `ping` returned `200 {"pong":true}` and a wrong signature `401 invalid credential`. A real GitHub delivery to a public host was not part of this check.

Repositories that are not on GitHub, or a controller GitHub cannot reach, use the other two paths in [intake](intake.md): the `post-receive` hook relay (`POST /api/v1/intake/{repo}` with a per-repository secret, spooled and retried by the sender) and bounded `git ls-remote` polling.

## Fully local operation

Everything except GitHub works with no public name, no certificate and no outbound call. The steps below are the order that worked on the verification host; the admin commands work before the controller starts and while it runs ([configuration](configuration.md#host-local-administration)).

1. **Bind loopback** (the defaults: `api_listen = "127.0.0.1:7080"`, `listen = "127.0.0.1:7443"`) and leave `public_url` unset; the controller then builds its URLs from the bound address. The session cookie works from `http://localhost:7080` (a `localhost` origin is a secure context); any other hostname needs HTTPS, which is what the [proxy](#tls-and-a-reverse-proxy) is for. Leave the GitHub App, GitHub sign-in and mail files out: absent means disabled.
2. **Identity and namespace, on the host:** `sentinel admin bootstrap --data-dir D --username root` (password on standard input), `sentinel admin tenant create --data-dir D --slug acme` (prints the `tnt_` id), `sentinel admin pool create --data-dir D --name local --tenant acme`. `sentinel admin token issue …` makes CLI credentials; a super administrator is not a member of the tenant, so API reads under `/tenants/acme/…` answer `not_found` until the account is added to it (the host-local `admin` commands and the controller log are the view meanwhile).
3. **A source that needs no GitHub.** A binding's remote is `https://` or `ssh://` only: a local path or a `file://` URL is **not** accepted, so a repository on the same host is served over SSH (or HTTPS with your own CA). Approve the authority with `sentinel admin settings set source_destinations '["ssh://git@127.0.0.1:2222"]' --data-dir D`, then `sentinel admin source create --data-dir D --tenant tnt_… --name app` and `… bind --repo rep_… --expected 0` with the binding JSON on standard input (`remote`, `allowed_refs`, `pipeline_path`, `trust` as the `known_hosts` line of the host key, `[127.0.0.1]:2222 ssh-ed25519 …` for a non-default port, and `{"Ssh":{"private_key":"…"}}`), then `… hook-token --repo rep_…` for the repository's intake secret ([sources](sources.md#commands)).
4. **Events.** Install [`examples/hooks/post-receive`](../examples/hooks/post-receive) in the bare repository with a `sentinel-hook.env` beside it whose `SENTINEL_INTAKE_URL` is `http://127.0.0.1:7080/api/v1/intake/rep_…` (plain HTTP is acceptable on loopback; the hook secret is a bearer credential, so use HTTPS anywhere else). A push then reaches intake inside the push's own `post-receive` window. Bounded `git ls-remote` polling (`sentinel admin source poll`) is the alternative. There is no webhook and no public address.
5. **A worker** on the same machine: `sentinel admin worker enroll --data-dir D --pool local > secret-file`, then `sentinel worker enroll --controller-url http://127.0.0.1:7080 --config worker.toml --data-dir W < secret-file` as the worker's account and `sentinel worker --config worker.toml`. A worker on another machine needs `public_url` over HTTPS ([workers](workers.md)).
6. **Images.** Jobs run pinned `name@sha256:…` images and the worker asks `podman image exists` before pulling ([executor](executor.md#the-image-pull)); an anonymous pull of a resident digest does not contact the registry. On a host with no outbound network, pull the images into the worker account's Podman store beforehand (or `podman load` them). Job containers have no network anyway unless the worker sets `job_network = "egress"`.

Unavailable locally by design: GitHub sign-in, the GitHub webhook and GitHub Checks (GitHub must reach you and you must reach GitHub), email delivery (`sentinel admin invite` and `account` mint links instead).

### Checking it

[`scripts/release/check-local-mode.sh`](../scripts/release/check-local-mode.sh) runs the whole list above in one go from the unpacked server and worker packages: an `sshd` of the calling account on `127.0.0.1:42222` with a throwaway host key and deploy key serves a bare repository, the controller and a worker run with the data below a work directory, a push runs the hook, and the script requires the job's attempt to finish `Passed` and both processes to stop with exit 0 on `SIGTERM`. Run it as an unprivileged account with rootless Podman inside a network namespace that has only loopback (the header of the script gives the `unshare` line) after loading the busybox image.

Findings, 2026-10-29, on the reference host (x86_64, no nested KVM; kernel 7.0; Podman 5.7.0; the 0.1.0-dev release packages of this branch; an unprivileged account with private Podman storage; `unshare --net` with only `lo`):

- **No network was used.** In the namespace `ip route` was empty and both `curl https://github.com` (name resolution failed) and `curl https://1.1.1.1` (no route: the connection failed at once) failed. The controller logged `mail_disabled` and `checks_disabled` and made no attempt to leave the host.
- **A run completed.** The bootstrap, tenant, pool, source, hook-token and enrollment commands succeeded in that order; the worker connected (`link_connected`, `executor_ready`); a push over SSH ran the hook; intake settled the delivery `dispatched:run_…`; the worker's attempt started and finished `Passed` in about 0.9 s (image resident, `--network none`: `/proc/net/dev` inside the job listed `lo` only); the worker and then the controller stopped on `SIGTERM` with exit 0.
- **Rough edges found.** (a) Rootless Podman fell back to the `cgroupfs` cgroup manager because the account had no systemd user session in that shell (a warning, not a failure). (b) A super administrator cannot read tenant runs through the API without membership (above); the first draft of this guide assumed it could. (c) A `file://` or local-path source does not exist, contrary to what an earlier version of this section said; the SSH source is the supported local one.
- **Not covered:** a second machine, polling instead of the hook, an `https://` source, and a restart of either process mid-run.
