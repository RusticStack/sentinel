# Architecture

For people who change Sentinel: what the parts are, how a job moves through them, and why it is built this way. How a part works inside is written in its crate.

```text
push, schedule, API ──> controller ──────────────── worker ──> container or microVM
                        │  │  one SQLite writer      │           one per attempt
browser ──> web ────────┘  │  objects, logs          │  caches, mirrors, images
CLI, MCP ──────────────────┘                         │  log spool
                                                     └─ dials the controller over TLS
```

## Parts

| Part | Does | Never does |
|---|---|---|
| Controller, `sentinel server` | takes events, compiles pipelines, schedules, stores results, serves the API, answers GitHub | run code from a repository |
| Worker, `sentinel worker` | checks out, restores caches, runs the steps in a sandbox, reports | open a port, or decide what it may run |
| Web interface, `web/` (Next.js, with a few Go routes) | renders the API for a signed-in person | hold a credential, a database or a rule of its own |
| CLI and `sentinel mcp` | call the same API with a scoped token | reach past the API; only `sentinel admin` opens the database, on the controller's host |

They are separate processes so that a job that breaks out of its sandbox lands in the account of a worker, not beside the database, the master key and the GitHub App's key. Everything the interface can do goes through the public API, so a deployment without it loses nothing but the pages.

| Crate | Owns |
|---|---|
| `sentinel-core` | ids and the state machine of a job; no input or output |
| `sentinel-pipeline` | the pipeline language, its compiler and the run spec |
| `sentinel-protocol` | what travels between the parts: messages, summaries, limits, log records, redaction |
| `sentinel-store` | the database, objects, logs, backup, and placement |
| `sentinel-git` | Git as a bounded subprocess: fetches, checkouts, a worker's mirrors |
| `sentinel-github` | the client for GitHub's API |
| `sentinel-intake` | from an event to a compiled run |
| `sentinel-checks` | results on their way to GitHub |
| `sentinel-mail` | outgoing mail |
| `sentinel-link` | the connection between controller and worker; its `controller` feature adds the dispatcher |
| `sentinel-cache` | the worker's caches |
| `sentinel-worker` | attempts: preparation, sandboxes, log spool, recovery |
| `sentinel-agent` | the first process of every sandbox: starts the steps |
| `sentinel-auth` | passwords, tokens, sealing of stored secrets |
| `sentinel-api` | HTTP: routes, sessions, OAuth, event streams |
| `sentinel` | the binary: command line, configuration, start and stop |

Without features the binary is the portable CLI. `server` and `worker` add the two roles, on Linux only.

## How a job travels

1. **Intake.** A webhook, a poll or a schedule is stored before it is acknowledged, and a delivery that arrives twice is stored once. A verified signature or the repository's hook secret is what makes it trusted, not its contents.
2. **Compile.** The controller fetches the pipeline file at that exact commit and compiles it into an immutable run spec. Later stages read the spec and never the file again, so a push cannot change a run that exists, and a rerun executes the same thing.
3. **Place.** The commit that queues a job wakes the dispatcher. In one transaction it picks a job for a worker and leases it.
4. **Offer.** The offer goes out on the connection the worker opened. The worker acknowledges, and only then receives the spec and the job's secrets. An offer without an answer returns to the queue: nothing has run.
5. **Prepare.** Source and image arrive in parallel, then the caches. A job that asked for reuse and whose declared inputs did not change ends here with the stored result, marked as reused.
6. **Run.** Steps run in order in one sandbox. Output is redacted, written to the worker's disk, sent, and acknowledged when it is on the controller's disk.
7. **Finish.** Artifacts are uploaded while the sandbox's files exist, and a required one that is missing fails the job. The worker's report is applied in one transaction with all that follows from it: dependent jobs, released capacity and locks, the run's state, the check for GitHub.

Whoever waits is woken by the commit: the dispatcher, event streams, long polls, the GitHub outbox. While a job is queued or held, the dispatcher also looks every two seconds, for leases and waits that ran out. Otherwise it rests until the next commit or until the next approval runs out.

## The state of a job

```text
blocked ─> queued ─> leased ─> preparing ─> running ─> finalizing ─> passed
             ^          │      └──────────────┬──────────────┘
             └──────────┘                     └─> failed, allowed_failure, timed_out, canceled, infra_failed
         offer not taken, or lost to a fault and safe to run again
```

A job that has not started can also end as `skipped`, `canceled` or `timed_out`. `sentinel-core::state` holds every edge and who may take it, and its tests walk all combinations.

- **A fence makes an old worker harmless.** Every lease raises a counter on the job, and every report names the one it was given. A worker that was cut off, paused or replaced reports with an old number, and that changes nothing.
- **Delivery is at least once, execution at most once per lease.** When an acknowledged attempt is lost, nobody knows which of its side effects happened. The job goes back to the queue only when its worker reported that preparation failed or gave it back because it stops, so no step had run, or when the worker is gone and the pipeline calls the job `repeatable`; at most twice, and otherwise it ends as `infra_failed` ([the rule](pipeline-schema.md#running-again-after-a-fault-repeatable)).
- **The worker gives up first.** It measures its lease on its own clock from the moment it sent the heartbeat, and stops the job some seconds before the controller could expire it. The two clocks are never compared. If something of that job cannot be ended, the worker connects again with a capacity that leaves out what the job had, so the rest of the machine goes on taking jobs.
- **A slow disk ends no job.** How long a lease still has is kept in the controller's memory, so a heartbeat is answered while the database waits for the disk, and the worker does none of its own disk work on the thread that sends it. Whoever ends a lease changes the row and that memory in one step. Reports wait for the disk: a worker is told that its verdict is in only when it is written.
- **`infra_failed` is never the repository's fault.** It is kept apart from `failed` everywhere, so that a broken machine does not look like a broken test.
- **A cancel is a wish that is stored.** It is pushed to the worker, and repeated with each heartbeat until the worker reports. The worker sends `TERM`, waits, then removes the sandbox. A finalizer is part of the job, not of the cleanup, so it cannot keep a cancelled job alive.
- **A failure passes through skips.** A job skipped because something before it failed counts as failed for the jobs behind it.

After a crash the rows are the truth. A controller that starts puts unanswered offers back into the queue before it accepts a worker. How much time the leases had left it does not know, so every worker gets a whole lease from the moment it can connect: a restart does not end running jobs, however long it takes, as long as the worker is answered within the 25 seconds after its last heartbeat. A worker keeps a marker on disk for each attempt from before it starts until its report was sent. When it starts it removes what the dead process left running, delivers the saved logs, and gives those attempts up. If it cannot list or remove a sandbox it takes no work, because steps nobody watches could still be running.

## Data

The controller's data directory holds the database, objects under the digest of their content, log segments, and the master key. Four rules keep it whole:

- **One process owns the database, and one thread writes it.** A second controller on the same file is refused at the start. Writers send that thread a closure; readers use a small pool of read-only connections. Nothing slow happens inside either.
- **A reference is stored after its bytes.** Bytes go to a temporary file, are verified, synced and renamed, and then the row is committed. A crash can leave a file without a row, never a row without its file.
- **A log says what it lacks.** Lost output is a declared gap, and a log with a gap does not read as complete.
- **Every tenant's row names its tenant,** and queries filter by it. The same content uploaded by two tenants is stored twice, because a shared copy would tell one of them what the other has.

Secret values are sealed with the master key, each bound to the row that owns it. The key is a file outside the database, so a copy of the database alone opens none of them. A backup has to include it.

## Isolation

| Boundary | How |
|---|---|
| Job and worker host | A rootless container: no capabilities, bounds on CPU, memory, processes and disk. What it changes in its image is in a layer of its own, which goes with it and which the worker measures but never reads. Or, on a machine with KVM, a Firecracker microVM with its own kernel, which is the default there |
| Job and network | No network, unless the operator grants it to that worker. Then the internet, and private networks only where the operator names them: rules in the job's own network namespace, loaded before anything of the job runs. If they cannot be loaded, the job does not start |
| Job and the next job | Workspace and sandbox are new for each attempt and removed after it |
| Job and shared caches | A job gets its own copy, by reflink where the file system can. Never a hard link, through which a job could write into the cache itself |
| Pull request and protected branch | Caches are kept apart by trust: a pull request, a verified push to a branch that is allowed by its exact name, and everything else |
| Tenant and tenant | Caches, mirrors and private images are kept by tenant or repository on every worker. A pool belongs to one tenant unless it is shared by an explicit grant |
| Worker and controller | TLS 1.3 with both certificates pinned by fingerprint. A worker reaches only the attempts it holds |
| Secrets and jobs | Only a run whose pipeline is the file of its commit on an allowed ref receives them, over the link, after the acknowledgement. They are redacted from output before it touches a disk |

A container shares the host's kernel, so it holds back mistakes, not an attacker. That is why pull requests from forks do not run. The same goes for a container's disk limit: the worker measures what a job has written and stops it, and a job that means to can still fill the machine's disk. The disk of a microVM has a fixed size. [Security](../SECURITY.md) lists what is protected and what is not.

### What a job can tell about its neighbours

On a worker that several organizations share, a job sees no process, file, name or connection of another job. That the machine does something else besides can still be read from its state:

| A job can tell | In a container | In a microVM |
|---|---|---|
| Load, memory in use, disk activity and uptime of the machine (`/proc/loadavg`, `/proc/pressure`), and when another container starts, because all of them run the same file of Sentinel's agent and a job can watch it | yes | no, it has a kernel of its own |
| Free space and files on the worker's disk | yes | no, its disk is its own |
| Where the worker keeps its data and images, and the number of its account | yes | no |
| The address the machine goes out with, with `egress` | yes | yes |
| That an image without credentials is already there, because another job used it | yes | yes |
| That the machine ran a job with `docker: true` in the same image and size before, and when: the engine's ID, its networks and the dates of its files are the ones of the snapshot that all of them start from | no such jobs | yes |
| That it runs slower, or waits, because the machine is busy | yes | yes |

`isolation = "microvm"` closes the first three. The last three are not hidden on one machine: an engine of its own would start each such job half a second later. Images pulled without credentials are kept once for everybody, because a store for each organization would download and hold every image again; images pulled with credentials are kept apart. A pool of its own closes all three.

## Caches

The speed of a warm run comes from here: toolchain images, Git mirrors, dependency and compiler caches stay on the worker's own disk, and a job waits a bounded time for a worker that already has its image.

- A cache is a set of immutable generations. A job works on its copy, and a job that passes publishes a new generation.
- What a cache is for decides what its key has to match: `downloads` survive a changed lockfile, `dependencies` need every recorded input to match, and `compiler` leaves the decision to the build tool.
- Anything wrong with a cache is a miss, never a failed build. And a restored file never looks newer than a changed source, because a build tool that skips work it should do is a false green.
- Between workers a cache travels through the controller. It gets a few seconds; after that the job builds it again.

## Decisions

| Decision | Because | What lost |
|---|---|---|
| Our own scheduler, storage and caches | They are where the time goes. Everything else (containers, TLS, Git, SQLite) is taken from others | A plugin or automation framework; Kubernetes; a message broker |
| SQLite, one writer | Constraints, partial indexes and online backup, with nothing to run. A durable commit costs one disk sync in any engine, so a faster engine would not make the controller faster | PostgreSQL: one more service to run. An embedded key-value store: every constraint in our own code |
| One active controller | Placement, quotas and idempotency are each correct because one transaction sees everything | Two controllers on a shared file, which SQLite does not support across hosts |
| Threads, no async runtime | Connections are bounded and few, and Git, Podman and the disk block anyway. Stacks are cheap, and code that blocks is easy to read | An async runtime through every crate |
| Workers dial out, certificates are pinned | A machine behind NAT works without an open port, and no third party is in the path | A relay or VPN of our own; SSH from the controller, which would need a key to every machine |
| Offers are pushed | A free worker starts within milliseconds of the commit | Workers that poll: slower, and busy when idle |
| Rootless Podman and Firecracker | No daemon with root's rights; a microVM where the kernel must not be shared | Docker's socket, which is root on the host. QEMU, too heavy for one VM per job. Cloud Hypervisor, which booted Linux guests more slowly and took more memory. Firecracker's jailer, which needs root: a user namespace, a chroot, a systemd scope and seccomp stand in for it |
| The workspace enters a microVM as a stream. A cache is shown to it on a read-only drive of which the worker writes only the listing: the contents are the cached files themselves. Only what a job changed comes back | Firecracker has no shared file system. A start then takes the same time whatever a cache holds, and nothing is held twice | virtio block devices for the workspace, which every job changes. A drive with the archive of a cache. Copying the cache in, which took minutes for the large ones and is still done for a job with a Docker engine |
| Our own pipeline language, strict | What it does not know is an error, so nothing is silently ignored. The compiler knows inputs, outputs and caches before anything runs | Interpreting GitHub's workflow syntax. A repository that wants to keep its workflows uses [runner mode](runner-mode.md), where GitHub's own runner reads them |
| Results reach GitHub through an outbox | GitHub being slow or down delays a check, not a job | Calling GitHub from the path of a job |
| [Stored data is carried along](compatibility.md); commands and the HTTP API may still change | Installations hold data that has to stay, but no release has promised anybody a command | Starting again with an empty database when a format changes. Keeping every old command |

## Deliberately absent

- **A second active controller**, and moving a running job to another machine ([ideas](ideas.md) has what it would take).
- **Overcommit.** The memory and CPU a job declares are reserved for it.
- **Reuse of a test result nobody asked for.** Commands run every time unless the job declares its inputs and opts in, and a reused result says so.
- **Docker for jobs in a container.** There is no way to give them the host's socket. A job that needs an engine gets [one of its own](pipeline-schema.md#docker-docker) in a microVM.
- **Privileges in a pipeline file.** It names secrets, labels and resources; it cannot grant network, mounts or another repository.
- **A model or a service in the diagnosis of a failure.** The excerpt of a failed job is found by fixed rules, and text from a job is marked as untrusted for whoever reads it.
