# Runner mode

GitHub keeps orchestrating a workflow, and Sentinel supplies one ephemeral self-hosted runner for each job whose
`runs-on:` names a Sentinel label (`sentinel-4vcpu-ubuntu-2404`; [runner classes](configuration.md#runner-classes)).
The runner is GitHub's own; Sentinel registers it, runs it in a sandbox of its own, and removes both.

## Private repositories only

Runner mode serves repositories GitHub calls private: `private` is true and `visibility` is `private`. Anyone may open
a pull request against a public repository, a whole enterprise against an internal one, and GitHub does not say of a
job whether it runs a pull request's code or whose, so Sentinel cannot tell such jobs apart and refuses them all.
In a private repository, whoever may fork it and open a pull request can run code on your workers if the repository's
own Actions settings let fork pull requests run workflows.

The visibility is asked for, never assumed:

- **turning runner mode on** (`POST /tenants/{slug}/runner-mode`, `admin runner-mode set`) asks GitHub about the
  tenant's bound repositories. It is refused when none is private, and names the ones that will not be served;
- **a queued job** is refused as `failed:runner_public_repository` when its delivery does not state a private repository;
- **before every registration** the repository is read again. In an organization the runner group is read too: one
  that admits public repositories (`allows_public_repositories`) gets no runner, because GitHub could hand it their jobs;
- **`repository.publicized`**, or a comparison that finds the repository no longer private, takes back its queued jobs
  and stops the runners that wait for one. A job already running finishes.

## A runner's life

1. A `queued` delivery becomes one row of demand. Each queued job that no live runner waits for gets one **lease**: the
   capacity of a worker that names the class among its labels, 2 GiB of memory per vCPU.
2. The worker accepts, or declines when it has no egress, no room on its disk, no microVM setup, or an image it cannot
   start from yet. The first container or guest of an image waits minutes for a copy of it, so the worker makes that copy
   when it starts (`runner_image_ready`), and tries again every minute while it does not hold the image
   (`runner_image_unusable`). A worker that declined, or whose runner ended before it had a job, gets no offer for 30
   seconds.
3. The controller registers a just-in-time runner named `sentinel-<lease id>` and sends its configuration to the worker.
4. GitHub gives a job to any runner whose labels and group match, not necessarily to the one placed for it. The runner
   name in `in_progress` says which lease the job took; any repository of the tenant may be the one.
5. The runner takes one job and exits. The worker removes the sandbox and says so, and only then is the capacity free.

A lease also ends when its job completes or is cancelled, 2 minutes (`idle_ms`) after registration without a job, after
6.5 hours, or when its registration fails. The worker is told to stop the sandbox. An idle runner is first removed at
GitHub, so no job can reach it while it stops; one GitHub reports busy is kept, because its delivery is only late.

**A lost link changes nothing.** The worker names the leases it holds when it attaches and with every heartbeat. One it
does not name is over; one the controller does not count is stopped. A worker that restarts removes every sandbox its
predecessor left before it attaches, so its jobs' runners are replaced.

**Missed deliveries are repaired.** GitHub does not redeliver them. Every `reconcile_ms` (1 minute) the controller
compares 8 repositories by rotation, and up to 8 more whose jobs have waited 5 minutes, with GitHub's own jobs.

**GitHub's time is not Sentinel's.** One thread makes every GitHub call of runner mode. Dispatch, heartbeats and running
jobs never wait for it. A repository whose calls fail is left alone for 5 seconds, doubling up to 5 minutes.

## What GitHub says and what it does not

| Documented | Used for |
|---|---|
| [`workflow_job`](https://docs.github.com/en/webhooks/webhook-events-and-payloads#workflow_job): ids, labels, status, conclusion, the runner's name once it has one. No pull request and no head repository | demand and binding, never trust |
| [Self-hosted runners](https://docs.github.com/en/rest/actions/self-hosted-runners): registration needs a name, a group and labels and answers `409` for a conflict; the listing filters by name; a runner has `busy`; removal is forced and may answer `422` | an unclear registration is looked up by name; `busy` is read before an idle runner is removed, and a refused removal means it has a job |
| [Runner groups](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access): private repositories only, unless the owner allows public ones | the check before each registration |
| [Removal](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/remove-runners): an ephemeral runner not heard from for a day is removed | a registration a crash hid from Sentinel |
| [Limits](https://docs.github.com/en/actions/reference/limits): a job waits at most 24 hours for a runner | older demand is dropped |

What removing a busy runner does, and which labels besides the requested one a just-in-time runner carries, is not
documented. Use a Sentinel label alone in `runs-on:`.

## The configuration is a credential

Whoever holds the encoded configuration can register as that runner and take a job. It is in the controller's memory
from GitHub's answer to the frame that carries it, whose buffer is wiped, and is never stored or logged; if the frame is
lost the runner is given up. The worker hands it to the runner on standard input: the image's entry point
([`START`](../crates/sentinel-worker/src/runner.rs), [`examples/runner/sentinel-runner`](../examples/runner/sentinel-runner))
reads one line, bounds it and execs `Runner.Listener run --jitconfig <value>`, the one form the runner takes it in. The
listener writes the settings it derives into its installation directory. Both stay inside the container and go with it.

## The sandbox

A rootless Podman container per lease, named `sentinel-runner-<lease>`, from the image the operator pinned by digest:

- `--cap-drop ALL`, `no-new-privileges`, the class's CPU and memory, 4096 processes, no core dumps;
- the runner's user is the worker's own account (`--userns keep-id`). The one host path it writes is `_work`, a directory
  of the lease; `_diag` and `/tmp` are bounded tmpfs mounts and everything else is the container's own layer;
- `_work` and that layer may hold 16 GiB together; past it the sandbox is stopped;
- the teardown removes the container and the directory. One that fails is retried, with the lease still held.

## Egress without a route to the host

A runner needs the network, so `[runner]` requires `job_network = "egress"`. Before the runner starts, the worker loads
nftables refusals into the container's own network namespace, and fails the start if it cannot. Refused are every
address the host holds, loopback (except the container's own), link-local and cloud metadata addresses, multicast and reserved
ranges, and the controller link by address and port. Names resolve through a forwarder at `192.0.2.53`, because the
host's resolver is usually among the refused addresses. There is no IPv6: no address, no route, and a rule that drops it.

Private ranges of your network (`10.0.0.0/8` and the like) are reachable unless a host firewall says otherwise.

## Actions secrets are GitHub's

Sentinel never asks for them: the App reads Actions and registers runners, nothing more
([GitHub App](github-app.md#runner-mode-permissions)). A workflow's secrets exist inside the runner for the life of the job. Job
logs, artifacts and `actions/cache` stay on GitHub.

## A runner in a microVM

`[runner] sandbox = "microvm"` runs each lease in a Firecracker guest, the job VM of the [executor](architecture.md#how-a-job-travels) with the
same egress policy, snapshots and startup reconciliation:

- the configuration goes into the guest's in-memory secret directory, and the entry point removes the file once read;
- the guest image carries the Docker engine, so `container:` jobs, `services:` and Docker actions work inside the VM. The
  daemon runs as root there and the listener as `runner`;
- the worker logs `runner_started` with `mode` (`cold` or `restored`), `ready_ns`, `snapshot_built` and `fallback`;
- a worker whose microVM setup is missing or failed its check declines every offer.

The image is [`examples/Containerfile.runner-guest`](../examples/Containerfile.runner-guest): any runner image plus
Ubuntu's `docker.io` and [its entry point](../examples/runner/sentinel-runner-guest). Only Linux guests exist.

## The runner image and its update policy

A worker starts runners from an image it pins by digest, built from
[`examples/Containerfile.runner`](../examples/Containerfile.runner):

- **What it carries.** The official `actions/runner` at a pinned version, its own entry point at
  `/usr/local/bin/sentinel-runner` ([`START`](../crates/sentinel-worker/src/runner.rs)), and the
  tools a runner needs to start and check a job out — `bash`, `ca-certificates`, `curl`, `git`,
  `gzip`, `jq`, the `libicu` its runtime loads, `tar` and `unzip`. This image carries only what the
  runner itself needs; the toolchains a workflow expects are in the images built on it
  ([runner images](runner-images.md)).
- **Pinned version.** `2.339.1`, recorded in the image's `io.sentinel.runner.version` label, so an
  operator reads what a digest carries without running it. The build downloads the release's own
  tarball and checks it against the sha256 in that release's notes, so the image cannot carry a build
  the version does not name. It fails on any architecture without an official artifact: `amd64`
  takes `actions-runner-linux-x64`, `arm64` takes `actions-runner-linux-arm64`.
- **Not root.** The runner runs as uid 1001 (`runner`, `HOME=/home/runner`, installed under
  `/home/runner`), which the sandbox maps to the worker's own account with `--userns keep-id`, so a
  job's work directory is writable by it.

**The update policy is the image's, not the runner's.** `run` is a just-in-time configuration's only
interface, and it takes no `--disableupdate`: the updater is not switched off by a flag. What holds
instead is the structure around it — a sandbox starts from the digest the worker pinned, the worker
pulls never, and a runner that replaced itself would do so in that container's own layer, which the
teardown removes; the next runner is the same digest again. So a job never runs a runner build the
operator did not pin, and the version that moves is the image's:

- **pinned**: the operator states the reference by digest and a tag is refused
  ([runner image](configuration.md#runner-image));
- **rebuilt inside GitHub's 30-day window**: a self-hosted runner more than 30 days behind the
  current release is refused registration and stops being handed jobs
  ([the changelog](https://github.blog/changelog/2026-06-12-github-actions-minimum-version-enforcement-timeline-for-self-hosted-runners/));
- **the version is bumped by a commit that also moves the checksum**, so moving it is a reviewed
  change. That window is a review obligation: nothing in the image, the worker or the store checks
  it, and a digest that falls behind fails at GitHub rather than here.

**Publishing it.** [`scripts/release/publish-runner-image.sh`](../scripts/release/publish-runner-image.sh)
builds the image, checks that the version its label reports is the one the Containerfile pins, pushes it,
and prints the line a worker states:

```sh
scripts/release/publish-runner-image.sh ghcr.io/rusticstack/sentinel-runner
# a worker pins this line:
# image = "ghcr.io/rusticstack/sentinel-runner@sha256:…"
```

Run it once per architecture that serves runner mode, since `amd64` and `arm64` build different artifacts
and publish different digests, and publish before any worker names one: a sandbox pulls never, so a worker
that states a digest it does not hold declines every runner lease. Once an image is published, run
the sandbox suite against it: pull the digest, then `crates/sentinel-worker/tests/runner_sandbox.rs` with
`SENTINEL_PODMAN_TESTS=1` and `SENTINEL_RUNNER_IMAGE` set to the same reference.

## Not proven yet

No real GitHub job has run through runner mode. The tests use a GitHub that behaves as documented
([`runner_mode`](../crates/sentinel-link/tests/runner_mode.rs)), and on x86_64 the real runner image in a container and a
scripted runner in a guest ([`runner_sandbox`](../crates/sentinel-worker/tests/runner_sandbox.rs)). A trial on a private
repository has to show: a job that succeeds, fails and is cancelled; the labels GitHub gives the runner; what it answers
when a busy runner is removed; a worker killed during a job; `container:` and `services:` in a guest; and arm64.
Windows runners do not exist.
