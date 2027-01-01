# Performance

What Sentinel measures about itself, how to run it, and the current numbers. A number appears here only with the record it came from; everything else is under [Not measured](#not-measured).

A record is one line of JSON in [`bench/records/`](../bench/records). It names the commit the measured binary was built from, the binary's SHA-256, the host by an anonymised label and its processor, the parameters, and the samples or their percentiles. A harness refuses to start when it cannot say them, and a test refuses a committed record made from an uncommitted change. Percentiles are nearest rank, so each is a value that was measured. Records of different hosts are never combined.

## Current numbers

Except where a section says otherwise, these were taken on 2026-12-25 on `kvm-host` (AMD Ryzen 9 7900, 24 threads, 125 GiB, ext4, Podman 5.7.0) at commit `8267fbe5`, with the host's verification lock held and CPU pressure under 2 % at the start of each sample. The host also runs production services, and everything measured ran at idle CPU and I/O priority beside them, so a busy moment there is in the tails.

### Release gates

v0.1 is released when all four pass on hardware the project owns. The thresholds live in [`bench/pilots.json`](../bench/pilots.json) and do not move to fit a result.

| Gate | Passes when | State |
|---|---|---|
| G1 engine overhead | wall time less the job's own steps is at most 4 s at p95 on every pilot lane, 20 samples each | **Passes.** gson 1.42 s; ripgrep 2.30 s; cli 2.71 s |
| G2 against a GitHub runner | every pilot lane takes at most 0.75x the time of a self-hosted GitHub Actions runner on the same host at the same commit, fresh tests forced on both sides | **No result.** The only GitHub series is two months older and has five samples; against it the lanes stand at 0.35 (ripgrep), 0.47 (gson) and 0.58 (cli) |
| G3 right verdicts | 500 jobs on three workers, while workers and the controller are killed and links are cut, end with no wrong verdict | **Passes** with three worker processes on one host: none wrong in 2,585 ([below](#verdicts-under-faults)). Not run with three machines |
| G4 first run | a fresh install reaches its first green run in 30 minutes by [the guide](onboarding.md) | Not measured |

Blacksmith is a comparison to publish when access exists, never a gate.

### Verdicts under faults

G3 starts a controller and three workers, pushes pipelines made from a seed, and compares what Sentinel recorded of every job with what the job was built to do: its state and failure class, the outcome and exit code of each step, its log, outputs and the digests of its artifacts. A few seconds after one fault the next begins. A job lost to a fault may end as `infra_failed`, and only when a fault on its worker at that time explains it.

| Seed | Host | Isolation | Jobs | Faults | As built | Lost to a fault | Wrong |
|---|---|---|---|---|---|---|---|
| 3 | `kvm-host` | container | all kinds but `services:` | 31 | 497 | 24 | 0 |
| 2 | `reference-host` | container | all kinds but `services:` | 13 | 511 | 10 | 0 |
| 21 | `reference-host` | container | all kinds | 22 | 511 | 11 | 0 |
| 23 | `kvm-host` | microVM | all kinds, and `docker: true` | 28 | 515 | 6 | 0 |
| 14 | `kvm-host` | container | the same few caches, with inputs that change | 37 | 477 | 23 | 0 |

- **Faults:** the worker killed alone, with its Podman processes, and with its containers too; its link silent or refused, for 8 seconds and for longer than its lease; the controller killed and restarted.
- **All kinds:** steps that pass, fail, run out of time or memory, die of a signal, may fail, run after a failure, or leave a process behind; cancels before, during and after a job; a container that is removed or whose first process is killed from outside, or a microVM that is killed; needs, matrices, reruns, `services:` that serve, end or never get ready, large logs, artifacts, outputs, locks, concurrency groups, caches and reused results.
- **In microVMs** the jobs with `services:` still run in containers, as they always do.
- **Caches:** overlapping pushes change the input of the same caches, and the build in them compares times in whole seconds. A result that hides a change counts as wrong.

The records are in [`gates.jsonl`](../bench/records/gates.jsonl), taken on 2026-12-29 on hosts that did other work at the time.

### Pilot lanes

Warm: an unchanged tree and the caches of the run before, every test executed. The worker and its jobs were held to one six-core complex (`0-5,12-17`). Seconds, 20 samples a lane, from [`pilots.jsonl`](../bench/records/pilots.jsonl). They were taken on 2026-12-29 at `5ee7e01f`, with CPU pressure under 10 % at the start of each sample:

| Lane | Wall p50 | Wall p95 | Steps p50 | Overhead p50 | Overhead p95 |
|---|---|---|---|---|---|
| cli (Go) | 59.0 | 63.6 | 57.0 | 2.04 | 2.71 |
| ripgrep (Rust) | 8.3 | 10.0 | 7.2 | 1.07 | 2.30 |
| gson (Maven, three JDKs at once) | 37.7 | 37.9 | 36.4 | 1.25 | 1.42 |

Where the overhead goes, median seconds along the job that finished last:

| Lane | Push to queued | Placement | Prepare | of which cache restore | After the last step | Report |
|---|---|---|---|---|---|---|
| cli | 0.29 | 0.56 | 1.00 | 0.11 | 0.17 | 0.02 |
| ripgrep | 0.26 | 0.28 | 0.36 | 0.01 | 0.15 | 0.02 |
| gson | 0.25 | 0.16 | 0.66 | 0.01 | 0.14 | 0.02 |

The caches (cli 1.85 GB in 40,000 files, ripgrep 1.49 GB, gson 0.17 to 0.19 GB a job) are laid under the job instead of copied, and the verdict does not wait until they are sealed again and the workspace is deleted. The placement of cli and ripgrep holds that work of the job before: the harness pushes again as soon as it has a verdict, and the job takes the whole worker.

**The unflattering case.** Those figures force every test to run. The cli project's own workflow lets Go keep its test cache, and then a GitHub runner on this host finished in 59 s at the median (October, five samples, [`github.jsonl`](../bench/records/github.jsonl)): less than Sentinel needs with fresh tests. Sentinel's last series with the test cache on, at `8267fbe5`, took 60.2 s (ten samples), because no cached test result carried over from one job to the next. In a container they now do, which a test proves on a small module; the lane has not been measured again since.

### Latency

End to end on one host, from [`latency.jsonl`](../bench/records/latency.jsonl). Milliseconds.

| What | n | p50 | p95 | p99 | Budget (p95) |
|---|---|---|---|---|---|
| Push event to its acknowledgement | 273 | 9.5 | 10.1 | 19.7 | 250 |
| Push event to the job being queued | 200 | 154 | 163 | 189 | 250 |
| Queued to offered to an idle worker | 200 | 10 | 12 | 20 | 100 |
| Offer to the worker's acknowledgement | 200 | 9 | 11 | 29 | 100 |
| Push event to the first line of the job's process | 200 | 686 | 734 | 871 | 1,000 |
| Job's last line to the client holding the verdict | 200 | 723 | 776 | 832 | none |
| Log line printed to received by a follower | 1,000 | 9.6 | 10.2 | 19.1 | 250 |
| Cancel to the job having ended | 30 | 688 | 714 | 794 | 2,000 |
| Restoring a 64 MiB cache of 1,000 files | 30 | 73 | 76 | 76 | 500 |
| Failure summary of a 100 MiB log | 150 | 14.8 | 15.7 | 16.5 | 200 |

One `fdatasync` takes 9 ms on this host's disk (below), which is most of every single-digit figure.

### Micro benches

From [`micro.jsonl`](../bench/records/micro.jsonl), taken on 2026-12-27 at commit `04f461dc`.

| Bench | What | p50 | p95 |
|---|---|---|---|
| `store` | one job's writes from run to outcome with the passes beside it, commits left out | 1.40 ms | 1.62 ms |
| | the reads of that job by the passes, the link and the interface | 0.26 ms | 0.28 ms |
| | a worker's free capacity beside 1,000 attempts | 3.3 µs | 3.3 µs |
| | the same beside 100,000 attempts | 3.3 µs | 3.5 µs |
| | one batch of 512 when a retention change is applied to 100,000 attempts | 10.8 ms | 11.3 ms |
| `logs` | sync of a log segment | 9.2 ms | 9.8 ms |
| | cost of a 256-byte frame acknowledged alone | 9.2 ms | 9.4 ms |
| | the same in a burst of 64 | 0.15 ms | 0.15 ms |
| `cache` | restore of 20,008 files, 875 MB, by copying | 862 ms | 886 ms |
| | publishing it for the first time | 1,040 ms | 1,097 ms |
| | publishing it again unchanged | 317 ms | 351 ms |
| | publishing it again with one file in a hundred rewritten | 817 ms | 851 ms |
| `fleet` | one placement, 10,000 queued jobs and 100 workers | 0.08 ms | 0.12 ms |

The whole burst was placed in 3.4 s over seven waves.

### At rest, and per running job

From [`rest.jsonl`](../bench/records/rest.jsonl), taken on 2027-01-01 on `reference-host` (AMD EPYC 9645, 12 threads of it, 30 GiB) at commit `2d95abf3`: a controller, one worker and the web interface, watched for a minute each with no job, one job and four jobs that only sleep.

| | No job | One job | Four jobs |
|---|---|---|---|
| Controller: resident memory, of it its own | 25.3 MiB, 9.1 | 29.4 MiB, 10.9 | 29.8 MiB, 11.3 |
| Controller: wake-ups per second | 1.1 | 1.4 | 1.3 |
| Controller: CPU time per minute | 20 ms | 20 ms | 20 ms |
| Worker: resident memory, of it its own | 12.6 MiB, 1.7 | 15.0 MiB, 2.1 | 16.0 MiB, 3.1 |
| Worker: wake-ups per second | 0.5 | 3.4 | 9.4 |
| Worker: CPU time per minute | under 10 ms | 70 ms | 260 ms |
| Web interface: resident memory, of it its own | 95.7 MiB, 43.5 | 95.7 MiB, 43.5 | 95.7 MiB, 43.5 |
| Web interface: wake-ups per second | 0.1 | under 0.1 | under 0.1 |
| Web interface: CPU time per minute | under 10 ms | under 10 ms | under 10 ms |

What is not a process's own memory is mostly pages of the executable, which the kernel can drop and read again. A job costs the worker little. The agent that is the first process of each container took 0.8 MiB for one job and 1.0 MiB for four together, with pages they share counted once. The containers' monitors are not counted, and nobody had the web interface open: one page was fetched before it was watched.

### While the disk stands still

From [`stall.jsonl`](../bench/records/stall.jsonl), taken on 2026-12-30 on `reference-host` with the release packages of `bbe8efed` and of the older `19591169`. Every write and sync below the controller's data directory waited for 5, 15 or 40 seconds, in half of the runs the worker's too, while nine jobs were running or about to start. Six runs for each length and commit:

| The disk stands for | Jobs lost at `19591169` | Jobs lost at `bbe8efed` | A run asked for meanwhile starts at `bbe8efed` |
|---|---|---|---|
| 5 s | 0 of 54 | 0 of 54 | within 7.0 s of the disk's return |
| 15 s | 0 of 54 | 0 of 54 | within 2.2 s |
| 40 s | **54 of 54**, their leases expired | **0 of 54**, every line of their logs kept | within 2.2 s |

- **What waits:** no job starts while the disk stands. A request for a run and a sign-in wait for it, and after 10 seconds they are answered with 503. That answer does not mean refused: every such run was created once the disk was back, so repeat the request with its idempotency key.
- **What goes on:** running jobs, and the lists of runs and the runs themselves, over the API within 14 ms. The log of a running job, and its page, waited for the disk in 3 of the 18 runs at `bbe8efed`. Reads no longer wait for a flush, which tests prove; that has not been measured again.
- **Limits:** the standing disk was simulated by a library loaded into Sentinel's processes. Podman's own storage went on, and reads came from memory. Four installations ran side by side, and jobs ran in containers. The 15 and 40 second runs had the machine to themselves, the 5 second runs did not. Runs of 15 and 40 seconds beside other work are in the record, marked as not exclusive, and not in the table: at 15 seconds the older commit lost 7 jobs in one of them, `bbe8efed` none in any, though starts and results came up to 40 seconds late. One more run of the older commit ended without a result. The program that took these numbers is not in the repository.

## How to run it

From a committed checkout, one command takes each of the numbers that decide a release, on a [verification host](../scripts/verify/on-host.sh) that it waits to have to itself, and appends the record:

```sh
bench/measure.sh g1      # the pilot lanes, then the gate: about 45 minutes; g1 microvm runs them in microVMs, beside the gate
bench/measure.sh g2 cli=OWNER/REPO ripgrep=OWNER/REPO gson=OWNER/REPO
bench/measure.sh rest    # at rest, and per running job
```

The harnesses behind it can be run by themselves. They need Linux, Python 3.12, rootless Podman, `openssl` and Git, and they bring up their own controller, workers and Git server in a scratch directory. Commit first: a record from a changed tree says so and cannot be committed.

```sh
cargo build --release --locked --all-features -p sentinel -p sentinel-bench
cargo build --release --locked -p sentinel-agent --target "$(uname -m)-unknown-linux-musl"
export SENTINEL_AGENT=$PWD/target/$(uname -m)-unknown-linux-musl/release/sentinel-agent
export SENTINEL_BENCH_HOST_LABEL=kvm-host
B=target/release

python3 bench/latency.py --binary $B/sentinel
python3 bench/micro.py --binary $B/sentinel-bench
python3 bench/rest.py --binary $B/sentinel      # with --web web/.next/standalone/server.mjs also the web interface
python3 bench/pilot.py cli --clone "$FORK_URL" --binary $B/sentinel       # also ripgrep, gson
python3 bench/gates.py g1
```

Each measurement prints its record as the one line on standard output that starts with `{`; `--out FILE` also appends it to a file. `--help` lists the rest, such as the `small-edit` and `cold` conditions of a lane. `FORK_URL` is a fork you control that has the lane's commit; nothing is pushed to it.

**G2** needs a fork of each lane's project on GitHub, and `gh` signed in to an account that administers them. `bench/measure.sh g2` does the rest, one lane after the other:

- It pushes the branch `sentinel-bench` to the fork: the lane's commit with [`bench/github/LANE.yml`](../bench/github) as its only workflow, which has the steps of the lane's row, every test run each time.
- It turns Actions on in the fork and asks for approval of every outsider's run, because a runner of yours will serve a public repository.
- It puts GitHub's `actions/runner` on the host, one for cli and ripgrep and three for gson, with a home and tools of its own, held to the other core complex, ten processors and 26 GiB like the worker's jobs.
- It pushes 21 empty commits one at a time, deletes the runners, reads the runs back and judges the gate.

Take `g1` on the same day: its records are Sentinel's side. For the unflattering case, take a second cli series by hand with `bench/github.py` and `GOFLAGS` left out, and collect it with `--test-cache`; the gate prints it and never judges it. The gate compares medians and passes a lane only when the 95 % upper bound of the ratio, from resampling both series, is within the threshold.

**G3** starts its three workers on this host. It kills a worker with all it started, so it needs a delegated cgroup, which `on-host.sh` provides; elsewhere `systemd-run --user --pipe --wait -p Delegate=yes -p DelegateSubgroup=command` does.

```sh
python3 bench/gates.py g3 --binary $B/sentinel --seed 3 --fault-every 5
python3 bench/gates.py g3 --binary $B/sentinel --seed 14 --fault-every 5 --caches
SENTINEL_FIRECRACKER=/path/to/firecracker SENTINEL_GUEST_KERNEL=/path/to/vmlinux \
  python3 bench/gates.py g3 --binary $B/sentinel --seed 23 --fault-every 5 --isolation microvm
```

It prints one table and every difference, and exits with 1 when there is one. The seed repeats the jobs and the order of the faults, not the moment at which one strikes.

With real machines it runs on the controller's host and takes a file that names the workers:

```json
[{"name": "w1", "ssh": ["ssh", "worker-1"], "binary": "/var/tmp/bench/sentinel", "root": "/var/tmp/bench", "arch": "amd64"}]
```

```sh
python3 bench/gates.py g3 --binary $B/sentinel --fleet fleet.json
```

The `ssh` command must open a shell without a prompt, as an account with rootless Podman, and the binary must be the same commit built for that machine. Link and Git traffic come back through the ssh session, so no port is opened. The gate kills only the processes it started. The fleet path has not been run yet.

## Not measured

- G2 with a current GitHub series, G3 on three machines, G4.
- The cli lane with Go's cached test results, now that they carry over from one job to the next.
- The pilot lanes cold and after a small edit, and a series of them in microVMs instead of containers.
- A cache volume that can clone files (XFS, btrfs), where restore and publish would not copy.
- `arm64-host`, and on `reference-host` anything but the verdicts under faults.
- A block device that stands still or answers with errors, and many workers or microVMs while it does.
- Memory and CPU with many workers or a large store, sign-in and token checks, backup and restore times, microVM start with and without a Docker engine, transfer between workers and the controller, and anything on Blacksmith.
