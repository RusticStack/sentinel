# Deployment

How the controller runs on a machine, and what is around it. [Onboarding](onboarding.md) is the shortest way to a first run; [workers](workers.md) is about the machines that run jobs.

## Install the controller

The server package has everything: the controller, the web interface with the Node that runs it, and the packages of the workers it hands out. Unpack it and run the program in it:

```sh
sudo sentinel-*/bin/sentinel server install --public-url https://ci.example.com
```

It needs Linux on x86_64 or arm64 with systemd and glibc 2.39 or newer, `git` and an SSH client. It checks all of that, and that ports 7080, 7081 and 7443 are free, before it changes anything. Then it makes two accounts without a login, places the release, writes the configuration and two services, starts them, and says what is left to do. If any of it fails, everything it made is removed again. Exit status 0 is done, 1 failed and undone, 2 refused with nothing changed.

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
| `/etc/sentinel/proxy/` | The configuration of a reverse proxy for this site, for Caddy, for nginx and for [Coolify's proxy](coolify.md) |
| `/var/lib/sentinel` | Database, `master.key`, logs, artifacts; readable to the account `sentinel-server` alone |
| `/var/lib/sentinel-update` | How the last [update](upgrades.md#updates-from-github) went |
| `/usr/local/bin/sentinel` | The command, for [administration](cli.md#host-administration) |
| `sentinel-server.service`, `sentinel-web.service` | The controller and the web interface; change them with `systemctl edit` |
| `sentinel-update.path`, `sentinel-update.service` | Install a release that the controller asks for, as root |

The web interface parses what strangers send, so it has an account of its own, `sentinel-web`, which can read neither the database nor the key. Both services run without privileges, with a read-only file system and a filter on system calls; `MemoryMax=` and `TasksMax=` in them are starting points, not measurements. `systemctl status sentinel-server` shows whether the controller serves, or what it is doing before that.

### Upgrade

Releases are installed [from the web interface, or by themselves](upgrades.md#updates-from-github); `sudo sentinel server update` does it from the machine. For a package that you have, such as a build of your own, unpack it and run the program in it:

```sh
sudo sentinel-*/bin/sentinel server upgrade
```

It asks the new release whether it can work with the configuration and the database, switches, and waits until both services answer. The controller copies the database before it migrates it. A release that does not come up is taken back by itself, with the database as it was. Upgrade the workers afterwards ([workers](workers.md#upgrade)); [upgrades](upgrades.md) has the details.

`sudo sentinel server rollback` returns to the release before. If that one cannot read the database any more, it says so; `--discard-changes` then puts the copy from before the upgrade back, and what happened since is lost.

### Remove

```sh
sudo sentinel server uninstall --keep-data     # or --delete-data
```

This removes the services, the accounts, the files and what `--caddy` added. With `--keep-data` the data directory stays, readable to root, and a later installation takes it over. To move a controller, install it on the new machine and [restore a backup](operate.md#restore) there.

### By hand

[`examples/sentinel-server.service`](../examples/sentinel-server.service) and [`sentinel-web.service`](../examples/sentinel-web.service) are the units the installer writes; their headers have the commands that make the accounts.

## TLS and a reverse proxy

A reverse proxy ends TLS for the public address, and `public_url` in the [configuration](configuration.md) is exactly that address. `--caddy` sets one up. For another one the installer prints what to add, and keeps it in `/etc/sentinel/proxy/`; [`examples/sentinel.nginx.conf`](../examples/sentinel.nginx.conf) and [`examples/Caddyfile`](../examples/Caddyfile) are complete files. Where Coolify holds ports 80 and 443, see [behind Coolify](coolify.md).

| Traffic | Goes to |
|---|---|
| `/api/v1/`, `/oauth/`, `/auth/github/`, `/.well-known/`, `/dl/`, `/mcp`, `/device` | The controller, `127.0.0.1:7080` |
| Everything else | The web interface, `127.0.0.1:7081` |
| Workers | Port 7443, **not through the proxy**: the link has its own TLS with a pinned certificate ([workers](workers.md)) |

Everybody who uses the deployment sees this name: in links, mails, GitHub checks, and on its certificate. If several organizations use it that are not to know of each other, choose a name that belongs to none of them, and do not let its certificate or DNS record list names of theirs.

For a proxy you configure yourself:

- **One address for both.** The browser reads logs and makes changes at the controller directly, so a proxy that sends everything to the web interface leaves it unable to sign anyone in.
- **HTTPS.** Browsers accept the session cookie only over HTTPS, or from `localhost`.
- **Overwrite `X-Forwarded-For`**, never append to it. The controller limits requests per client and takes the last entry of the last such header as the client.
- **Do not buffer answers**, and allow reads of an hour: logs and events arrive as they are written.
- **Allow bodies of 8 MiB**, the size of an upload chunk, and pass them on unchanged: webhook signatures cover the raw bytes.
- **SELinux** (Fedora, RHEL) keeps a proxy from connecting to the two ports, and it answers 502. `setsebool -P httpd_can_network_connect on` allows it.
- **Keep few idle connections**, for less than 5 seconds. The controller serves 64 connections in all.

A sign-in that ends at the wrong address means that `public_url` is wrong.

### `trusted_proxies`

The addresses the proxy connects from: at most 64 addresses or networks, such as `["127.0.0.1", "10.89.0.0/24"]`. The default is loopback, which is right for a proxy on the controller's machine. The API has no TLS, so beyond the machine only these addresses may connect to it, wherever `api_listen` is; the log says once that somebody else tried (`api_peer_refused`). If the network is wider than the proxy, anything in it can choose whose allowance it uses.

### Without the web interface

Forward only the controller's paths from the table. OAuth clients under a path prefix also need the locations at the root of the host that [OAuth](api.md#oauth) lists.

## GitHub ingress

GitHub calls two addresses, so both have to be reachable from the internet over HTTPS: `{public_url}/api/v1/hooks/github/gha_…`, one for each App, for webhooks and `{public_url}/auth/github/callback` for [sign-in](accounts.md#sign-in). A [GitHub App](github-app.md) made with one click has both already.

To see that webhooks arrive, redeliver the `ping` under *Advanced* in the App's settings: `200 {"pong":true}` means that path, secret and signature are right. An unsigned or wrongly signed request is answered 401, so GitHub's addresses need no allowlist.

If GitHub cannot reach the controller, or a repository is not on GitHub, use a push hook or polling ([intake](intake.md)).

## Fully local operation

Everything except GitHub and mail works with no public name, no certificate and no connection to the internet. Start the controller [by hand](configuration.md#run-the-processes) and leave `public_url` out: both listeners are then on loopback, and `http://localhost:7080` is the address. Below, `D` is its data directory.

1. **Accounts.** `sentinel admin bootstrap --data-dir D --username root` with the password on standard input, then `tenant create --slug acme` and `pool create --name local --tenant acme`. An administrator of the platform is not a member of the organization, and sees its runs only once added to it.
2. **A repository**, served over SSH or HTTPS; a path or a `file://` URL is refused. Approve the server with `sentinel admin settings set source_destinations '["ssh://git@127.0.0.1:2222"]' --data-dir D`, then create and bind the repository and make its hook token ([sources](sources.md#commands)).
3. **Pushes.** Put [`examples/hooks/post-receive`](../examples/hooks/post-receive) into the bare repository, with a `sentinel-hook.env` beside it that names `http://127.0.0.1:7080/api/v1/intake/rep_…`. Use HTTPS if the repository is on another machine, because the hook sends a secret.
4. **A worker.** `sentinel admin worker enroll --data-dir D --pool local > secret-file`, then [enroll and start it](configuration.md#run-the-processes) under its own account.
5. **Images.** A pinned image that is already in the worker account's Podman store is not looked up anywhere, so load it beforehand: `sudo sentinel-worker podman load < image.tar`. Jobs with [`docker: true`](pipeline-schema.md#docker-docker) and runners in a microVM also need the engine's image, `public.ecr.aws/docker/library/docker@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c`, which a worker otherwise pulls when the first of them needs it.

[`scripts/release/check-local-mode.sh`](../scripts/release/check-local-mode.sh) does all of this from the unpacked packages, in a network namespace that has only loopback, and requires a push to end in a passed run.

## A worker as a systemd service

The [installer](workers.md) makes the account, writes the unit and starts it. If you build machines without it, start from [`examples/sentinel-worker.service`](../examples/sentinel-worker.service); its header has the commands. The unit refuses to run as root. Its account needs:

- subordinate ids that overlap no other account, and `newuidmap` and `newgidmap`;
- a user manager, from `loginctl enable-linger`, because every job runs in a scope of its own there;
- the group of `/dev/kvm`, for microVMs.

The limits in the unit are for the worker itself. **Jobs are not in its cgroup:** they are held to their own limits and to those set [on the controller](workers.md#limits-and-priority). To cap both together, see [beside other services](workers.md#beside-other-services).

The sandbox is weaker than the controller's, because rootless Podman needs user namespaces and setuid helpers, and jobs would inherit a filter on system calls. A data directory below `/tmp` or `/var/tmp` does not work, since the unit has its own.

### A user unit instead

The same file runs in the account's own manager. Copy it to `~/.config/systemd/user/` and:

- delete `User=`, `Group=`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `DevicePolicy=` and `DeviceAllow=`, which a user manager cannot apply;
- delete `ProtectSystem=`, `ProtectHome=`, `TemporaryFileSystem=` and `PrivateMounts=`: with any of them Podman fails with `cannot clone: Operation not permitted`;
- set `WantedBy=default.target`, and pass `--data-dir` and `TMPDIR` if the account does not own `/var/lib/sentinel-worker`.

Then run `systemctl --user enable --now sentinel-worker` as the account.

## Container examples

The controller fits a container: it needs nothing from the host's kernel. Workers belong on the host. There is no published image; build one from the unpacked release package. The files are Podman-first and work with Docker Compose too.

| For | Files in [`examples/`](../examples/) |
|---|---|
| Controller | `Containerfile.server`, `server-container.toml`, `compose.server.yaml`; as Quadlet `sentinel-server.container`, `sentinel-data.volume` |
| Web interface | `Containerfile.web`, the profile `web` of `compose.server.yaml`; as Quadlet `sentinel-web.container`, `sentinel.network` |
| Worker | `Containerfile.worker`, `compose.worker.yaml` |

The base image is Ubuntu 26.04. `--build-arg BASE=` takes another one with glibc 2.39 or newer.

### The controller

```sh
cd sentinel-<version>-x86_64-linux-server
podman build --format docker -f examples/Containerfile.server -t localhost/sentinel-server:<version> .
cp examples/server-container.toml examples/compose.server.yaml .
export SENTINEL_VERSION=<version>
podman compose -f compose.server.yaml up -d
podman compose -f compose.server.yaml exec server sentinel admin status
```

`--format docker` keeps the health check. The volume at `/var/lib/sentinel` holds the database and `master.key`; [back both up](operate.md#back-up), apart from each other. Set `public_url` in `server-container.toml`: without it no link the controller makes can be opened.

- **Ports.** 7080 and 7443 are published on the host's loopback. Change the address of 7443 when workers on other machines have to reach it, and never publish 7080 or 7081 beyond the reverse proxy.
- **Secrets.** Files such as the mail key must belong to uid 10001 with mode 0600. A bind mount from a rootless host cannot give that, so write them into the volume, from a container of the same image, and name them by their path in it.
- **The proxy's address.** The controller sees the container network, not the proxy. The Compose file fixes the network, its gateway and the address of the web interface, and `server-container.toml` lists the last two in `trusted_proxies`; change them together.
- **Quadlet.** Copy the `.container`, `.volume` and `.network` files to `~/.config/containers/systemd/` and `server-container.toml` to `~/.config/sentinel/`, then `systemctl --user daemon-reload` and start `sentinel-server`.

### The web interface

Its image is built from the sources at the release's tag:

```sh
git clone --branch v<version> <repository> && cd sentinel
podman build --format docker -f examples/Containerfile.web -t localhost/sentinel-web:<version> .
```

Then, beside the controller's Compose file, `podman compose -f compose.server.yaml --profile web up -d`. It holds no credential and no volume: it reads with the session of the browser. It listens on port 7081 of the host's loopback, and trusts the `X-Forwarded-For` of whoever connects there, so only the proxy may reach that port.

### A worker

```sh
cd sentinel-<version>-x86_64-linux-worker
podman build -f examples/Containerfile.worker -t localhost/sentinel-worker:<version> .
cp examples/compose.worker.yaml . && export SENTINEL_VERSION=<version>
podman compose -f compose.worker.yaml run --rm -T worker worker enroll --controller-url https://ci.example.com \
  --config /var/lib/sentinel-worker/worker.toml --data-dir /var/lib/sentinel-worker < secret-file
podman compose -f compose.worker.yaml up -d
```

This is for trying a worker out, or for a host where nothing can be installed. Podman runs inside Podman here, which has a price:

- It needs `privileged: true`. Under a rootless account that is never root on the host, but the outer container no longer confines what runs in it.
- Jobs have no network (`job_network = "egress"` does not work), and there are no microVMs.
- The account needs subordinate ids, and the volume grows with the images of the jobs.
