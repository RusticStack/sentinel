# What a job runs in

For people who write pipelines: what is there when a step starts, what it may do, and what ends it. How to write the file is in the [reference](pipeline-schema.md).

A job runs in a fresh container, or in a virtual machine of its own (a microVM) on workers that have KVM. The first step finds the repository checked out in `/workspace`. Afterwards everything is removed; what should stay has to be an [artifact](pipeline-schema.md), an output or a [cache](cache.md).

## The image

It needs `/bin/sh`, and `bash` for steps with `shell: bash`. Name it by digest. A job can write wherever its user may, `$HOME` included, and the next job finds the image as it was.

What a job may do to the system it runs in differs:

| | Container | microVM |
|---|---|---|
| What a tool puts under `/root` or `/usr/local`: `npm install -g`, `corepack enable`, an installer script | Works | Works |
| System packages | `apk add` works. `dnf` fails, and `apt-get` too, because they act as other users. With `-o APT::Sandbox::User=root`, `apt-get` installs what needs no account of its own | Works |
| `chown` to another user, `mount` | Fails, although the user is root: it has no capabilities | Works |

There are no hosted machines with everything on them, and no `sudo`. For a tool that the image lacks, in this order:

1. Use an image that has it. Most tools publish one, and a job can have its own image.
2. Unpack the tool's release into `/usr/local/bin`, or into a cache path to keep it, and call it from there.
3. Ask for a microVM with `runs_on: { isolation: microvm }` and install it there, which takes its time in every run.

A step that fails because a package cannot be installed into a container is marked with that reason and the ways out, in the run and in `sentinel status`.

In a container `TAR_OPTIONS=--no-same-owner` is set, because GNU tar would otherwise fail on every archive that names another owner. A job's own value replaces it.

These variables are always set and cannot be changed: `CI=true`, `SENTINEL_RUN`, `SENTINEL_JOB`, `SENTINEL_ATTEMPT`, `SENTINEL_SHA`, `SENTINEL_WORKSPACE`. The branch, the tag, the pull request or an input is there when the job [asks for it](pipeline-schema.md#variables).

## Size and time

| | Unless you say otherwise | |
|---|---|---|
| CPU | 2 | A microVM gets whole CPUs, rounded up |
| Memory | 4 GiB | No swap. In a microVM `/tmp` is part of it |
| Disk | 10 GiB, 1 to 1000 | The workspace, `/tmp`, all that the job changes in the image, outputs, restored caches and what [services](pipeline-schema.md#services-services) write together. No single file can be larger |
| Processes | 4096 in a container | |
| Time of the job | 1 hour, at most 24 | A step's own timeout never goes past it |

In a container every file, directory and link counts as 4 KiB at least, and the disk is measured while the job runs, so a fast writer can go over the limit for a moment before it is stopped. The same message, "exceeded the job's disk limit", appears when directories are nested more than 128 deep. In a microVM the disk is simply full.

Before the first step there are limits too: 10 minutes for all checkouts, 10 for caches that another job is still storing, 15 for pulling the image, a minute each for creating and starting the container.

## Network

**A job has no network** unless the owner of the worker allows it. Those workers have the label `egress`:

```yaml
    runs_on: { labels: [egress] }
```

On such a worker a job reaches the internet over IPv4, and its own [services](pipeline-schema.md#services-services) as always. It does not reach the worker itself, the controller's port for workers, cloud metadata addresses, or any private network: other machines beside the worker, and databases in the worker's container networks. A connection to one of them times out. The worker's owner can [name private networks](workers.md#private-networks) that jobs may reach. All of this is the same in a container and in a microVM.

A job reaches no site on its own machine, not even by its public name. A job that checks or triggers one, after a deployment for example, belongs on a worker elsewhere.

Names from the worker's own `/etc/hosts` do not work in a job; put them in a name server. A name that leads to a private address is resolved, and the address stays closed.

A step that fails on a worker without network, with a line such as "Could not resolve host" at its end, is marked with that reason and these two lines in the run and in `sentinel status`.

Without network, bring dependencies along: in the image, in the repository, or as [recipes](recipes.md) shows.

## How a step ends

Exit code 0 passes. Every other one fails the job, and the steps after it are left out unless their `if` says `failure()` or `always()` ([when a step runs](pipeline-schema.md#when-a-step-runs)). A step with `may_fail: true` fails [without failing the job](pipeline-schema.md#allowed-failures).

| You see | Meaning |
|---|---|
| `command_failed` | The command returned another code |
| `command_signaled` | A signal ended it. When a command inside the step was killed, the shell ends with 128 plus the signal's number, a plain code |
| `out_of_memory` | It needed more memory than the job has |
| `execution_timeout` | The step or the job took too long |
| `artifact_missing` | The commands passed, but no file matches a [required artifact](pipeline-schema.md#artifacts), or what matches is a link or a pipe, or was still being written |
| An infrastructure failure | Not your code: the worker, the image or the registry. |

A canceled job gets 30 seconds to end by itself.

**Outputs.** A step can export up to 8 values and the steps of a job 16 together, of which the job can pass on 8 to others. Each is text of at most 1 KiB. One that repeats a [secret](secrets.md) fails the step.

**`finalize`** runs a last command after the steps, for example to delete something in the cloud. It has 60 seconds, at most 5 minutes, gets no secrets, and never changes the result. Its output is not in the log. It does not run after a cancellation.
