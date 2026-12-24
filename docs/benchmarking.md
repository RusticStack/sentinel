# Benchmarking

`sentinel-bench` is a Linux-first benchmark runner in [`crates/sentinel-bench`](../crates/sentinel-bench). It runs one fixed workload repeatedly, measures each run with the monotonic clock, and writes **one JSON line per benchmark run**. It is a development tool, not part of the server/worker binaries.

## Workloads and runtimes

| Workload | Command | Purpose |
|---|---|---|
| `noop` | `true` (`cmd /c exit 0` on Windows) | Reproducible floor: process spawn, container start and teardown with no user work |
| `nonzero-exit` | `sh -c 'exit 3'` | Verifies the runner refuses to record a failed workload |

| Runtime | Measured process | Notes |
|---|---|---|
| `direct` | The workload itself | Host process-spawn floor |
| `podman` | `podman run --rm [--cpus N] [--memory M] <image> <workload>` | Rootless container floor; resource usage is that of the **podman client process**, not the container |

Run from the repository root with the release profile:

```sh
cargo bench-noop --runtime direct --warm-state warm --label <host-id>
cargo bench-noop --runtime podman --image docker.io/library/busybox@sha256:<digest> --warm-state warm --label <host-id> --output bench.jsonl
```

`--warm-state` is required and operator-declared; the runner cannot detect cache state and records how much it could establish (`warm_state_basis`, below). `--warmup` runs are executed but not recorded (default 2); `--samples` defaults to 20. Any non-zero or signalled exit aborts the run with exit status 1 and writes nothing. Always reference images by digest so the record is reproducible.

## Record format (`sentinel-bench/1`)

Top-level fields: `schema`, `bench_version`, `started_at_unix_ms` (wall-clock provenance only), `label`, `workload`, `runtime`, `warm_state`, `argv`, `limits {cpus, memory}`, `source {git_commit, git_dirty}`, `build {commit, dirty, profile, target, debug_assertions, binary_blake3}`, `tools {rustc, podman}`, `host`, `image {reference, digest, id}`, `warm_state_basis`, `interleave {runtimes, order, conditions}` (only for a group), `conditions`, `warmup`, `samples[]`, `summary`.

`host` records hostname, OS, kernel, CPU model, online CPUs, total memory, working directory and its filesystem/mount point, cgroup v2 controllers and user. `source` and `build` name the build, not the checkout: `build.rs` records the commit, the tracked-change state, the profile and the target when the runner is compiled (Cargo reruns the script when `HEAD`, the branch, the index, a source file of any crate under `crates/`, the workspace `Cargo.toml`, `Cargo.lock` or `.cargo/config.toml` change; an edit outside those, such as an environment variable that alters the compile, is not tracked), so a checkout moved to another commit afterwards, or a binary copied to a host without the checkout, still names the commit it was built from, and starting it costs no `git` process. `build.dirty` is true when a tracked file differed from the commit at build time; `build.profile` is Cargo's `PROFILE`; `build.debug_assertions` says whether debug assertions were on, and a `--contract` run refuses such a build, because a debug binary is not a baseline (`cargo bench-noop` builds with `--release`); `build.binary_blake3` is the BLAKE3 of the running executable, hashed once before the first sample (the scripts hash with SHA-256; the runner has no SHA-256 implementation and adds no dependency for one). `source` carries the same commit and dirty state; only a runner built outside a git checkout asks `git -C <the checkout it was built from>` when it starts, and then it refuses to measure or write anything when the commit cannot be read (for example a checkout owned by another user without `safe.directory`). A build-time value git could not give is absent from `build`, never a default. The host label stays optional in the runner (`SENTINEL_BENCH_HOST_LABEL` unset leaves `host.hostname` absent, so local dry runs work); the scripts below refuse to start without it. `tools.rustc` is the compiler that built the runner, captured at build time (Cargo rebuilds the runner when the toolchain changes), so it does not depend on `rustc` being on the runner user's `PATH`; `tools.podman` is read from `PATH` at run time for the Podman runtime. An absent value means the tool was unavailable, never a default.

Each sample has `index`, `elapsed_ns` (monotonic, spawn to reaped), `exit_code`, and on Unix the `wait4` usage of the direct child: `user_cpu_ns`, `system_cpu_ns`, `max_rss_kib`, `block_in`, `block_out`. Unmeasured fields are omitted. `summary` holds `count`, `min_ns`, `median_ns`, `p95_ns` (nearest-rank), `max_ns` and the spread: `mean_ns`, `stddev_ns` (sample, n - 1; absent for one sample) and `mad_ns` (median absolute deviation from the median, which one slow outlier cannot move). With fewer than 20 samples the nearest-rank p95 is the largest sample, so `summary` carries `"p95_is_max": true` and the p95 describes one run, not a tail; report such a record's median and spread, not its p95. Samples are sequential, single-observer measurements; do not add them to any other phase.

**Conditions.** `conditions` is read from the kernel around the measured window (before the first warm-up run and after the last sample): CPU pressure (`some`, avg10 and avg60) at the start and at the end, hypervisor steal time over the window in nanoseconds (`/proc/stat`), and cpu0's `scaling_governor`. A field the kernel does not expose (a VM often has no cpufreq; pressure needs PSI) is absent, never zero. A contract run refuses a start at or over 5 % pressure; the end values say whether the host got busy during the run, which a start check cannot. A run whose end pressure or steal is high is not a baseline, even though it was recorded.

In an interleaved group (below) the runtimes alternate, so one window around the group would charge each of them with the others' load. Each run of the group is probed on its own instead, and a record's `conditions` cover only that runtime's runs (its warm-ups and samples): the stall and steal fields are the sum of the deltas seen while that runtime's runs executed, `*_start` is read just before its first run and `*_end` just after its last, and a counter the kernel did not expose for some run is absent from the whole sum rather than a partial total. The counters are host-wide, so they say what the host was doing during that runtime's runs, not what the runtime caused. The group names this in `interleave.conditions` (`per-runtime`); a group record without that field was taken before it existed and holds one block shared by every runtime of its group.

**Warm state.** `--warm-state` stays operator-declared, and `warm_state_basis` says how much of it the runner could establish: `contract-prepare` (a cold contract condition: the contract's own per-run preparation resets the state, which the runner executes before every run, but does not observe), `warmup-run` (declared warm, and at least one identical unmeasured run completed before the first sample), or `unverified` (everything else: a cold declaration outside a contract, or warm with `--warmup 0`). A warm Podman run whose image is not present locally is refused, since the first sample would pull. Treat `unverified` records as indicative.

**Interleaved comparison.** `--interleave <runtime>` (repeatable) measures the extra runtimes in the same invocation, alternating with `--runtime` sample by sample in ABBA order: the order reverses every sample (A B, B A, A B, ...), so drift in host load, page cache or frequency lands on every runtime alike instead of on whichever ran last. Each runtime gets its own record, all naming the group in `interleave {runtimes, order, conditions}`, and each sample carries `seq`, its position in the whole sequence (with `--runtime direct --interleave scoped`, direct holds seq 0, 3, 4, 7, ... and scoped 1, 2, 5, 6, ...). Compare the runtimes of one group, not records taken in separate invocations at different times; the F05 and B01 comparisons ran back to back as separate invocations and are not interleaved.

**Script records.** Records written by the benchmark scripts rather than the runner (`b02-sentinel.sh`, `b03-latency.py`) carry a `build {commit, dirty, binary_sha256}` and a `host` block too, taken from the checkout named by `SENTINEL_SRC` / `--source`. A script refuses to start, before its first sample, without it: the commit and the tracked-change state must be readable (an unreadable state is not recorded as `null`), and `SENTINEL_BENCH_HOST_LABEL` must be an anonymized label (lower-case letters, digits and hyphens, no address). That rule lives in one place, `bench/benchstamp.py` (which `bench/stamp.sh`, `b03-latency.py`, `b09-harness.py`, `q13-fleet.py` and `microvm/m02_boot.py` use, and `b02-sentinel.sh` and `p14-pilot.sh` call before measuring), and the hygiene test imports its label pattern. Older B02, B03 and B04 records carry neither and are not back-filled.

**Naming the build.** A caller passes the build once: `bench/run-stamped.sh CHECKOUT BINARY b03 ROOT OUT` exports `SENTINEL_SRC` (the checkout the binary was built from) and `SENTINEL_BIN` (hashed into the record) and starts the harness; `bench/stamp.sh` run directly prints the stamp object. `sentinel-bench` stamps itself from the checkout it was built in. `b02-sentinel.sh`, `b03-latency.py`, `p14-pilot.sh`, `b09-harness.py`, `q13-fleet.py` (real runs; its simulated records carry no stamp on purpose), `microvm/m02_boot.py`, `k02-cache-clone.sh`, `f07-storage.sh` and the B05 scripts (`b05-cache.sh`, `b05-workloads.sh`, `b05-timed.sh` and the `b05-cache` driver, which refuses to start without the stamp the scripts pass in `B05_STAMP`) refuse to write without it, and a failed clone mode in K02 or F07 still writes an error line that carries it; `c02-engines.sh`, `k07-recipes.sh`, `k09-before-after.sh` and `r06-idle.sh` stamp the same way (the K09 meta line keeps its own `host` block and gets the `build`). The GitHub-collected baselines (`b01a-github.py`, `b02-github-collect.py`) measure no Sentinel build and carry none.

**Dirty means tracked changes.** `git_dirty` / `dirty` is true only when a tracked file differs from `HEAD` (`git status --porcelain --untracked-files=no`); untracked files are ignored, because a scratch file does not change what was built. A new source file that is not yet added therefore does not make a build dirty: `git add` it, or commit, before measuring.

**Shuffle seed.** `k02-cache-clone.sh`, `f07-storage.sh` and `b03b-ack.py` shuffle the clone-mode order per round from a recorded seed: every record carries `shuffle_seed`, and a round's order is `shuf` seeded with `<shuffle_seed>/<fs>/<round>` (`bench/stamp.sh` `shuffle_lines`), so the order can be reproduced. `SHUF_SEED=…` replays a run; otherwise a fresh seed is made and printed. `position` still records the realised order. `b03b-ack.py` draws a fresh seed (or takes `--seed`), prints it, writes `shuffle_seed` into every record and `seq` (the position in the realised order) into every sample. Records taken before this carry no seed; the two committed `b03b-ack` records used a fixed seed of 7 and no `seq`. `python3 -m unittest bench/test_bench_hygiene.py` replays a seed, checks that an untracked file leaves `dirty` false and a tracked edit sets it, and checks that the stamp text survives being spliced into a record with `sed`.

## F05 baseline: direct rootless runtime

Record: [`bench/f05-noop-baseline.jsonl`](../bench/f05-noop-baseline.jsonl), captured 2026-09-13 21:34 UTC+1.

| Item | Value |
|---|---|
| Host | `development-host`, Intel Core i7-13700KF, 24 logical CPUs, 15.5 GiB visible RAM |
| Environment | Ubuntu 24.04.4 LTS on WSL2, kernel `6.18.33.2-microsoft-standard-WSL2`, systemd PID 1 |
| Filesystem | ext4 on `/`, workdir `/home/benchmark` (native Linux disk, not `/mnt/d`) |
| Runtime | Podman 4.9.3, rootless as user `benchmark` (subuid/subgid `100000:65536`), runc, overlay, cgroup v2 via systemd, controllers `cpuset cpu io memory hugetlb pids rdma` |
| Image | `docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` |
| Source | Commit that introduced this file (the runner ran outside the checkout, so `source.git_commit` is absent in the record) — see the correction below |

**Correction (provenance of this record).** All four records carry `"source":{"git_commit":null,"git_dirty":null}` and `"tools":{"rustc":null,…}`: that runner build read both from `PATH` in the working directory, and it ran as `benchmark` in `/home/benchmark`, outside the checkout and without `rustc`. The values are not recoverable from the record and are **not** filled in after the fact; the only attribution is the commit that added the file, which says what source was checked in at the time, not what the measured binary was built from, and whether that tree was dirty is unknown. The runner always records both (above). Also note that the "cold" row's state is operator-declared (`--warm-state cold`) and cannot be verified from the record: it is one sample, starting about 155 ms after the direct run's record started, which leaves roughly 130 ms after the direct run's own work for `podman system prune` and the pre-sample `podman image inspect` — possible, but tight. Treat the cold figure as indicative only; the warm medians and p95s recompute exactly from their samples (0.252 ms, 250.4 ms and 252.3 ms medians, nearest-rank).

| Runtime | Warm state | Limits | Samples | min | median | p95 | max | client max RSS |
|---|---|---|---|---|---|---|---|---|
| direct | warm | none | 50 | 0.21 ms | 0.25 ms | 0.32 ms | 0.40 ms | 2.5 MiB |
| podman | cold (after `podman system prune`, image present) | none | 1 | 223 ms | – | – | – | 40.7 MiB |
| podman | warm | none | 20 | 233 ms | 250 ms | 269 ms | 272 ms | 40.2 MiB |
| podman | warm | `--cpus 1 --memory 256m` | 20 | 227 ms | 252 ms | 276 ms | 281 ms | 40.8 MiB |

Interpretation, limited to what was measured:

- Container start/teardown of an already-pulled image costs about **250 ms per job** on this host, roughly a thousand times the process-spawn floor. This is the floor that every future executor measurement subtracts against; it says nothing about checkout, cache or compile phases.
- Requesting CPU/memory limits did not change the start cost measurably. Whether the limits are **enforced** is unverified here and remains an F07 probe.
- Podman writes about 512 blocks per run even for a no-op; storage/cgroup churn is a candidate for later optimization, after profiling.
- The WSL2 kernel and the `/ is not a shared mount` warning make this a **development reference, not a production qualification**. Repeat the same commands on a dedicated Linux host and append the record before treating any number as a target.

### The same baseline on the verification VPS

Record: [`bench/f05-noop-vps.jsonl`](../bench/f05-noop-vps.jsonl), captured 2026-09-28 15:13 UTC with the same four commands and image.

| Item | Value |
|---|---|
| Host | reference-host VPS (QEMU guest), AMD EPYC 9645, 12 vCPUs, 31 GiB RAM |
| Environment | Ubuntu 26.04.1 LTS, kernel `7.0.0-31-generic` |
| Filesystem | ext4 on `/`, workdir `/home/benchmark` |
| Runtime | Podman 5.7.0, rootless as `benchmark`, runc, overlay, cgroup v2, controllers `cpuset cpu io memory hugetlb pids rdma misc dmem` |
| Source | `420ce8c`, `git_dirty: true` — the uncommitted change was the four store-test fixes committed in `defeb28`; nothing the runner builds or runs |
| Load | load average 0.97 before and 1.18 after; CPU pressure (`some`, avg60) 0.43 % before, 0.70 % after. Unrelated host workloads were idle for the run |

| Runtime | Warm state | Limits | Samples | min | median | p95 | max | client max RSS |
|---|---|---|---|---|---|---|---|---|
| direct | warm | none | 20 | 0.93 ms | 1.23 ms | 1.62 ms | 1.82 ms | 2.8 MiB |
| podman | cold (after `podman system prune`, image present) | none | 1 | 445 ms | – | – | – | 45.5 MiB |
| podman | warm | none | 20 | 396 ms | 428 ms | 464 ms | 465 ms | 46.4 MiB |
| podman | warm | `--cpus 1 --memory 256m` | 20 | 373 ms | 417 ms | 437 ms | 466 ms | 46.3 MiB |

- A warm container start costs about **420 ms** here, against 250 ms on the WSL2 development machine: the production-shaped host is slower, not faster, for this floor. Process spawn is about 1.2 ms against 0.25 ms. Neither difference is explained by this record (different CPUs, a virtualized guest, and Podman 5.7 against 4.9); profile before attributing it.
- Limits again make no measurable difference to start cost.
- An earlier attempt on 2026-09-27 started as the other CI burst (CPU pressure 68 %, load 14; warm median 1.36 s) and was discarded, not recorded: a contended host is not a baseline.

Interleaved current-tree floor: [`bench/noop-interleave.jsonl`](../bench/noop-interleave.jsonl), captured 2026-12-07 on quiet `reference-host` at commit `47f98ef`, alternating direct, scoped and Podman starts in ABBA order. Median/p95 were **0.784 / 1.051 ms** direct, **11.585 / 21.090 ms** for a user systemd scope and **311.911 / 339.574 ms** for rootless Podman with the pinned busybox image. This supersedes separate back-to-back invocations for runtime comparison; it still measures start/teardown only, not checkout or user work.

## K09 before/after: the cache path's own cost

Record: [`bench/k09-before-after.jsonl`](../bench/k09-before-after.jsonl) (first line carries host/kernel/filesystem provenance), driven by [`bench/k09-before-after.sh`](../bench/k09-before-after.sh). Every number is a real attempt through the worker's own path — fresh workspace, pinned local checkout, digest-pinned image, cache restore, rootless Podman steps, publication — not the `bench-noop` process-spawn floor.

| Item | Value |
|---|---|
| Host | `development-host`, Intel Core i7-13700KF, 24 logical CPUs |
| Environment | Ubuntu 24.04.4 LTS on WSL2, kernel `6.18.33.2-microsoft-standard-WSL2` |
| Filesystem | ext4 workdir `/srv/k09` (native Linux disk, not `/mnt/d`) |
| Runtime | Podman 4.9.3, rootless as `benchmark` |
| Image | `docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` |

**No-op job** — one `true` step; `bare` has no `cache:` block, `cache-cold` is the first run on an empty store (`absent → sealed`), `cache-warm` the steady state (`hit → unchanged`), two declared entries: a workspace path and an absolute mount path.

| Case | n | checkout | steps | finalize | total median | total p95 |
|---|---|---|---|---|---|---|
| noop-bare | 7 | 83.0 ms | 121.1 ms | 261.8 ms | 465.7 ms | 488.1 ms |
| noop-cache-cold | 1 | 82.5 ms | 100.7 ms | 298.3 ms | 481.5 ms | – |
| noop-cache-warm | 7 | 82.8 ms | 121.3 ms | 265.8 ms | 470.9 ms | 503.8 ms |

The warm cache path is small next to the bare job: the restore (lookup + lock + clone, 5.3 ms median, measured during preparation and so outside `total`) plus the `unchanged` commit-skip (2.7 ms inside `finalize`) for two entries — about 10.5 ms end to end, see the correction below (per-entry `lookup_ns`/`clone_ns`/`commit_ns` are on each record). The cold seal of the same two tiny entries costs ≈20–40 ms once.

**Incremental build** — the custom-tool recipe's `deps`/`build`/`test` steps on a fresh small source edit each sample: `nocache` runs the same steps with no `cache:` block (stores move under the workspace), `cold` wipes the store every run (`absent → sealed` ×3 entries), `warm` is primed at the base commit then runs sequential edits, numbered from 2 because the base tree's `lib.c` already returns 1 (numbering from 1 would make the first edit commit a no-op and the sample would measure nothing) — `deps.txt` never changes, so all three keys hit; the compile step prints `reused main.c` / `built lib.c` every run, and `cc` seals a new accumulating generation (`reused_bytes` grows across the samples).

| Case | n | checkout | steps | finalize | total median | total p95 |
|---|---|---|---|---|---|---|
| incremental-nocache | 7 | 82.6 ms | 423.1 ms | 282.4 ms | 788.3 ms | 822.5 ms |
| incremental-cold | 7 | 82.5 ms | 442.6 ms | 312.3 ms | 854.6 ms | 905.9 ms |
| incremental-warm | 7 | 82.5 ms | 422.3 ms | 274.2 ms | 778.8 ms | 833.0 ms |

Interpretation, limited to what was measured:

- On this fixture the warm-vs-nocache wall-clock delta is inside noise — the per-input build is a `cp`, so reuse saves ~1 ms. What the records do prove is the *mechanism*: every warm run hits all three entries, rebuilds exactly the changed input, and re-seals the compiler namespace. For a real wall-clock delta the reference-host K07 record is the honest citation: across three shuffled rounds (seed `6e055e7762177018`) the `rust` recipe's median steps are cold 1,203.2 ms and warm 648.2 ms ([`bench/k07-recipes.jsonl`](../bench/k07-recipes.jsonl)). **Its `small-edit` cases for Maven and Cargo are withdrawn:** when they ran, restored output was newer than the edited source, so the tools could skip the rebuild and the harness did not check what the program printed. No replacement has been measured.
- The cold cache path is *slower* than no cache by ≈66 ms median — the cost of sealing three generations inside `finalize`. That is the honest price of publication on a job that does real work; it is paid once per generation, not per file restored.
- Same caveat as the F05 baseline: a WSL2 development host, reference numbers only.

**Correction.** The committed record is unchanged; what the tables above claim about it is corrected here, recomputed from `bench/k09-before-after.jsonl`:

- The `total` column is `checkout_ns + steps_ns + finalize_ns`. It leaves out preparation after the checkout — `image_pull_ns`, `container_start_ns` (≈200 ms median) — and with it the **cache restore**, which runs in preparation, not in `finalize`. Including checkout, image pull, container start, steps and finalize, the medians are noop-bare 728.1 ms, noop-cache-warm 732.8 ms, incremental-nocache 1032.1 ms, incremental-warm 1039.8 ms.
- The warm path's cost is therefore not "≈5 ms inside `finalize`": the restore (per-entry `lookup_ns + lock_wait_ns + clone_ns`, summed over the two entries) is 5.34 ms median for noop-cache-warm and 7.52 ms for incremental-warm, *outside* `total`; the `unchanged` commit-skip is 2.65 ms median inside `finalize`. The honest warm-vs-bare delta of the no-op job is about 10.5 ms (5.2 ms in `total` plus the 5.3 ms restore) — still small, and still inside the run-to-run noise of the container start.
- The p95 column is an interpolated percentile; nearest-rank over the same seven samples gives noop-bare 488.5, noop-cache-warm 508.4, incremental-nocache 828.0, incremental-cold 917.4, incremental-warm 838.9 ms.
- The record holds 38 lines: one `meta` line and 37 attempts, one of which is the single `incremental-prime` run that seeds the warm case — 36 measured case samples plus the prime.

## B01: contracts and identical isolation

Part 14 measures representative checks under frozen contracts. The runner's `--contract`, `--lane`, `--condition` and `--root` options measure a contract lane only when the host and inputs match the contract, and its `scoped` runtime gives a direct process the same CPU and memory caps a container gets. See [benchmark contracts](benchmark-contracts.md) for the contract, the conditions, the identical-isolation comparison and its results.

## B09: reliability and performance scenarios, and the regression gate

`bench/b09-harness.py` runs the B09 scenarios (bursts, 1/3/10 workers, slow or full disks, shaped links (the real Tailcat relay scenario is recorded as blocked), partitions, restarts, a noisy tenant) on one verification host with every worker in its own process and network namespace, and appends `sentinel-bench/b09/1` records: one per repeat for performance scenarios (`kind: perf`, with a `summary.overhead_ns` distribution of at least 20 runs) and one per scenario for reliability scenarios. `bench/b09-git.py` is its Git fixture. Its header lists the faults it injects and how it removes them. No B09 result record is committed yet, so no B09 number is claimed anywhere in these documents.

**The gate.** `python3 bench/b09-gate.py BASELINE.jsonl CANDIDATE.jsonl` compares two such files and allows a 10% p95 overhead regression (`--max-regression`). Per scenario:

- The unit is one repeat's p95 overhead. A side's figure is the **median** of its repeats' p95s and its noise is the **spread** (max minus min) of those same p95s, so noise is measured between repeats and one slow run or one slow repeat decides nothing. A repeat whose p95 is the maximum of fewer than 20 runs, or with no passed run, is not counted.
- `pass`: the candidate median is within the baseline median plus 10%. `fail`: it is beyond that and the difference is larger than the larger of the two spreads. `inconclusive`: beyond 10% but inside the spread; take more repeats. `insufficient`: fewer than three usable repeats on either side (`--min-repeats`), or the scenario is missing from one file. `incomparable`: different workers, mode, runs, link, disk or job, or a baseline recorded with `--handicap-delay-ms`.
- Exit status: 1 for any `fail`, else 2 for any `insufficient` or `incomparable` or unreadable input, else 3 for any `inconclusive`, else 0. Only 0 is a pass; a missing or noisy result is never one.

**Sensitivity.** `--handicap-delay-ms N` on the harness adds N ms of delay each way to the link, recorded in the scenario as `injected_handicap`. `bench/test_b09_gate.py` encodes what that does to a run (overhead grows by 2N ms) and shows that, on a 100 ms baseline with a 4 ms spread, 6 ms each way fails the gate and 4 ms each way passes it. A real sensitivity run is the same candidate recorded twice on the same host, once with a handicap of the size the gate must resolve; it is part of the B09 result and has not been done. Run the unit tests with `python3 bench/test_b09_gate.py`.

**Fleet mode: workers on real hosts.** `run --fleet FLEET.json --scenarios fleet-w3-burst,...` keeps the controller and the Git fixture on the harness host and puts every worker on a host of the fleet file, so the 1/3/10-worker scenarios (`fleet-w{1,3,10}-{steady,burst}`) measure the control plane over real networks and real machines instead of namespaces on one host. Each identity is enrolled through the Q11 flow with its Q12 policy: the harness issues `sentinel admin worker enroll --pool shared --transport direct` with the host's ceilings (`--cpu-millis`, `--memory-bytes`, `--disk-bytes`) and priority, then runs `sentinel worker enroll --api-url ... --secret-stdin` on the host through its `exec` prefix, so the secret travels only on standard input and is kept in memory on the harness side. The identity then runs as a plain process (`nice`, `setsid`) from the host's `work_dir`. Ten workers are several identities per host, spread to the least loaded host first; a host that carries more than one identity must declare ceilings, and each identity is approved an equal share, so together they never exceed what the operator declared for that host. Without enough declared identities, or without ceilings on a shared host, the scenario is recorded `blocked` with the exact reason; nothing is invented. Before it starts, every used host must run the same `sentinel` binary as the kit (sha256 compared) or the scenario is `blocked`.

```json
{"controller": {"address": "192.0.2.10",
                "worker_bootstrap": {"release_url": "https://releases.example.com/sentinel/0.1.0", "release_sums": "/etc/sentinel/SHA256SUMS"}},
 "hosts": [{"label": "x86-a", "exec": ["ssh", "-F", "ssh-config", "host-a"], "sentinel": "/usr/local/bin/sentinel",
            "work_dir": "/var/tmp/b09", "api_url": "https://sentinel.example.com", "arch": "x86_64",
            "identities": 4, "priority": 0, "ceilings": {"cpu_millis": 4000, "memory_bytes": 8589934592, "disk_bytes": 42949672960}}]}
```

`controller.address` is the IP the hosts dial (the link, `listen`, and the Git fixture's certificate name); `worker_bootstrap` is passed into the harness controller's `[worker_bootstrap]` section, whose `api_url` is the hosts' `api_url` (all hosts must use the same one, and it must reach the harness controller's API on `127.0.0.1:47480`: a reverse proxy, or for a loopback `http://` URL a forward the operator keeps open). The `exec` prefix must run as the account that runs rootless Podman on that host. Records keep schema `sentinel-bench/b09/1`: the scenario carries a `fleet` shape (hosts, identities, per-identity ceilings, priority, architecture), so the gate compares fleet results only with fleet results of the same shape, and each repeat adds `fleet_hosts` (kernel, CPU model, CPU count, memory, binary digest), `conditions.hosts` (load and CPU pressure on every worker host at start and end; a repeat does not start until each is below the same 5% limit as the harness host), `runs_by_host` and `summary_by_host`, and every run carries the `host` label of the worker that ran its attempt. `--handicap-delay-ms` is refused in fleet mode (it shapes the harness host's veth links), and so is any other scenario: slow and full disks, partitions and restarts need namespaces and loop devices, which stay confined to the harness host.

**Cleanup.** Before anything starts on a host, a record with its `exec` prefix, working directory, configuration path and (once known) PID and worker id is written under `ROOT/fleet`. Exit, a signal, the end of each scenario and `cleanup --root ROOT` release every record from the record alone: the PID is signalled only while its command line still names that identity's own configuration file, containers labelled with its worker id are removed, and the `b09-` working directory is deleted (a record naming any other directory is refused). Nothing else on a worker host is touched. The controller's side of the identity disappears with the harness controller's data directory. `bench/test_b09_fleet.py` covers the fleet file, the identity plan, the ceiling split and this cleanup (on the verification host, with `env` as the exec prefix).

**Status.** The code and its unit tests exist; no fleet record is committed and no fleet number is claimed, because a run needs the worker hosts, a reachable `api_url` and a quiet window ([TODO.md B09-real-fleet-mode](../TODO.md)).

Limits: in the default mode the workers share one host, so the 3- and 10-worker scenarios measure control-plane fan-out and not the capacity of that many machines, and the 10% rule can only resolve what the repeat spread allows; a noisy host yields `inconclusive`, not a pass. Failure behavior under the same faults is in [failure drills](resilience.md#fault-scenarios).

**Stamp test and exceptions.** `bench/test_bench_hygiene.py` scans every `bench/*.jsonl`: each record must carry `build.commit` (not null) and a `host.hostname` that is an anonymized label (lower-case letters, digits and hyphens, no address). The files that predate the stamp are listed in the test as `LEGACY_UNSTAMPED`, each with its reason: the GitHub-collected and Woodpecker baselines and the legacy Go CI runs measured no Sentinel build, the dry-run files of the paired B11 harness have none, the older B01, B02, B03, B04, C02, F05, K07, K09, M02, Q09, R04, R06 and U01 records were taken before the stamp and are not back-filled, because a commit written after the fact would be invented, and six files record their source in a shape of their own and have no `build` or `host` block: `m01-detection.jsonl` (a short `commit` and a `host` label), `k07-recipes-microvm.jsonl` (neither), `u08-web-baseline.jsonl`, `u09-web-spikes.jsonl` and `u14-web-start.jsonl` (a short `code` hash and a `host_label`, written by `web/bench/web-bench.mjs` and its spike scripts) and `v01-release-profile.jsonl` (`measure-profile.sh`, a `source` block with `git_commit`). Their writers still emit those shapes; moving them to the common stamp changes the record shape and is not done here, and the existing lines stay as measured. The set is exact: a new file without a stamp fails, and a legacy file that becomes fully stamped must leave the list. No committed record has a null commit; a null commit is not an accepted exception. The same test lists the writers that stamp and checks that each still does.

**Benchmark lock.** There is one lock file per host for benchmarks and verification alike: `/var/tmp/sentinel-verify.lock`, or the path in `SENTINEL_VERIFY_LOCK`. `scripts/qualify/qualify.sh`, `b05-cache.sh`, `b05-workloads.sh`, `b09-harness.py`, `microvm/m02_boot.py` and `micro_contract.py` (so every [micro-contract bench](#micro-contract-benches)) take it; direct runs of `p14-pilot.sh`, `b02-sentinel.sh`, `b03-latency.py`, `c02-engines.sh`, `k07-recipes.sh`, `k09-before-after.sh`, `r06-idle.sh`, `f07-storage.sh` and `k02-cache-clone.sh` take the same file through `bench/lock.sh` or a non-inheritable `fcntl` descriptor; none uses a file under `/srv/sentinel`, which is the production tree. A script that runs a command under the lock uses `flock -x -o LOCK command` (`-o` closes the lock descriptor in the child), so a process the command starts and leaves behind cannot keep the lock after the script returns; the Python holders (`b09-harness.py`, `m02_boot.py`, `micro_contract.py`) take it with `fcntl.flock` on a descriptor Python opens non-inheritable, which has the same property, and a lock file the holder cannot open (for example one another account created read-only) is reported by name instead of as a traceback: a `blocked` record from `b09-harness.py`, a refusal with exit 3 from `micro_contract.py`, an exit with the lock path from `m02_boot.py`. The test fails any `flock` on a lock file or a command in `bench/` and `scripts/` (including one held in a shell variable) without `-o`, fails a lock path under `/srv/sentinel`, and checks with a real `flock` that an orphan the locked command leaves behind does not keep the lock; descriptor-form locks the shell owns (`flock 9`) are not command locks. The page-cache-dropping storage benches are therefore serialized with every other measurement; they also refuse a direct start unless CPU pressure avg60 is below 5%, which is the lock-and-idle policy for those host-wide drops on shared verification hosts. A harness smoke run ([below](#harness-smoke)) never takes the lock, and reports itself pending when a measurement holds it. No bench script uses the old `/srv/sentinel/runs/p14.lock`; that production-tree file is retired as a benchmark input and is deliberately not modified from this repository. `b01a-github.py` likewise has no production-tree default: its operator-created host-side runner directory comes from `SENTINEL_GH_DIR`, and that wrapper must serialize the runners on `/var/tmp/sentinel-verify.lock` with `flock -o`.

## Log-ack batching

The controller acknowledges log frames per burst: each frame is written with `LogStore::append_deferred`, then one `LogStore::sync` (an `fdatasync` of the segment) precedes one `LogAck` ([logs](logs.md)). `crates/sentinel-store/examples/log-ack-bench.rs` measures what that saves, through the real `LogStore` on the file system named by `--dir`: for each burst size (default 1, 8, 64, 256 frames) it stores `--frames` frames (default 4096) of `--frame-bytes` bytes (default 256) into a fresh store, `--rounds` times (default 5), reversing the order of the burst sizes every round. A burst of 1 is an acknowledgement, and so a sync, per frame. Run it through `bench/log-ack.sh`, which adds the `build` and `host` stamp (`SENTINEL_SRC`, `SENTINEL_BIN`, the example binary built from that checkout) and appends the line to `bench/log-ack.jsonl`.

Record `sentinel-bench/log-ack/1`: `frames`, `frame_bytes`, `rounds`, `order` (the burst sizes in the order each round ran them) and `results[]`, one entry per burst size with `burst_frames`, `syncs_per_run`, `elapsed_ns` (one per round, monotonic), `median_elapsed_ns`, `min_elapsed_ns`, `max_elapsed_ns`, `median_ns_per_frame`, `frames_per_s_median` and `sync_ns {count, median, p95, p95_is_max, max}` over every sync of every round (`p95_is_max` is true when fewer than 20 syncs were pooled; the per-round `elapsed_ns` carries no percentile). The spread of the per-run figures is in `elapsed_ns`; the sync percentiles pool every sync call of every round. A record is a baseline only from a quiet host with the stamp's host block naming the filesystem under `--dir` (a smoke run on a shared host proves the harness, not the saving).

Record: [`bench/log-ack.jsonl`](../bench/log-ack.jsonl), latest line captured 2026-12-07 on `reference-host` at commit `47f98ef` with start CPU pressure avg60 about 1.1 % and the shared verification lock held. This is the quiet-host baseline; the older `quiet_start: unverified` line stays in the file as history, not as the baseline.

| Item | Value |
|---|---|
| Host | `reference-host`, AMD EPYC 9645, 12 vCPUs, 31 GiB RAM, kernel `7.0.0-42-generic`, ext4 |
| Build | `47f98ef`, release, `dirty: false` |
| Workload | 4,096 frames of 256 bytes per run, fresh store per burst size, 5 rounds ABBA |

| Frames per burst | Frames/s (median) | ns per frame | Median run | Min–max | Syncs per run | `fdatasync` median / p95 |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 1,220 | 819,435 | 3,356 ms | 3,185–3,425 ms | 4,096 | 745 / 1,343 µs |
| 8 | 9,438 | 105,960 | 434 ms | 377–476 ms | 512 | 779 / 1,307 µs |
| 64 (the session's cadence) | 62,673 | 15,955 | 65.4 ms | 53.5–72.0 ms | 64 | 878 / 1,488 µs |
| 256 | 174,763 | 5,722 | 23.4 ms | 18.0–29.4 ms | 16 | 1,087 / 1,628 µs |

Interpretation, limited to this host:

- **The durability boundary dominates the path.** At the 64-frame cadence one 878 µs sync amortizes to 13.7 µs of the 16.0 µs charged per frame; at one frame per acknowledgement the 745 µs sync is nearly all of the 819 µs per-frame cost. Batching is therefore the saving the design predicts, while the absolute sync cost is the reference host's disk and filesystem, not a portable constant.
- **The spread is small beside the sync cost.** Burst 64 runs span 53.5–72.0 ms; the ordering reversed each round, so the spread is host/store noise rather than order effects.

## Checks lane delivery latency

`crates/sentinel-checks/examples/checks-lane-bench.rs` measures how long a run's checks wait between being enqueued and reaching GitHub. It builds a real `Store` on the file system named by `--dir`, starts the real `Lane` with the real `GithubChecks` publisher, and points the publisher's App at a fake GitHub endpoint on loopback (installation lookup, token mint, repository lookup, check-run create and update, with the same answers `tests/delivery.rs` scripts). A sample records `burst` runs back to back (`runs::create_run`, the provenance row and `checks::record_run`, the writes a push makes) and waits for the endpoint to receive every queued check of every run (an aggregate plus one per job, so two per run). The clock starts when the write of that run begins and stops at the endpoint's receive time for the first check, and again for the last. Each (round, burst) gets a fresh store, endpoint and lane, and one unmeasured run goes first: its latency is reported as `cold_first_run_ns` (installation lookup and token mint) and not pooled with the steady state. Burst sizes default to 1 and 8, `--runs` (default 16) runs per sample, `--rounds` (default 5) rounds, the order of the burst sizes reversing every round (ABBA). `--github-ms` adds a fixed delay to every reply of the fake endpoint, `--idle-ms` overrides `Config::idle` (the lane's production default is used otherwise).

What it measures and what it does not: the Sentinel side of the path (the commit notifier waking the lane, the guarded read, signing the App JWT and minting the token once, the HTTP request, the guarded write-back), on loopback with an endpoint that answers at once. It says nothing of GitHub's own latency or rate limits, and a TLS handshake is not in it (the endpoint is plain HTTP, as in the tests). Run it through `bench/checks-lane.sh`, which adds the `build` and `host` stamp (`SENTINEL_SRC`, `SENTINEL_BIN`, the example built from that checkout) and appends the line to `bench/checks-lane.jsonl`.

Record `sentinel-bench/checks-lane/1`: `rounds`, `runs`, `checks_per_run`, `github_delay_ms`, `lane_idle_ms`, `order`, `p95_is_max` (true below 20 pooled runs) and `results[]`, one per burst size with `burst_runs`, `runs_per_round`, `cold_first_run_ns` (one per round), and `enqueue_to_first_check_ns`, `enqueue_to_all_checks_ns` and `enqueue_write_ns`, each `{count, min, median, p95, max}` over every run of every round.

Record: [`bench/checks-lane.jsonl`](../bench/checks-lane.jsonl), captured 2026-12-07 on quiet `reference-host` at commit `47f98ef` with uncommitted changes to tracked files (`dirty: true`), so the exact build cannot be reproduced. With one run per burst, enqueue → first check was **42.1 ms median / 56.1 ms p95** and enqueue → all checks **84.2 / 98.1 ms**; with eight runs per burst the medians were **294.9 ms** and **384.2 ms** (p95s 627.9 and 669.7 ms). The enqueue write itself cost 823 µs median at burst 1 and 509 µs at burst 8; cold first runs cost about 90 ms per round. The endpoint is loopback and immediate, so these are Sentinel-side costs only.

## S3 hashing and signing

`crates/sentinel-s3/examples/s3-hash-bench.rs` times what a put costs on the CPU before a byte leaves: `client::body_hashes` (the signed SHA-256 payload hash and `Content-MD5` from one 64 KiB-chunk walk, as `put_object` and `upload_part` call it), `sigv4::sha256_hex` and `client::content_md5` alone, the two-pass alternative (`sha256_then_md5`) the one-walk design replaced, and `sigv4::authorization` (Signature V4 signing of a PutObject's headers, independent of the payload). No network, no service, no allocation of the payload inside the timed region. Payload sizes default to 4 KiB, 64 KiB, 1 MiB and 16 MiB (`--sizes`, bytes); each case repeats until it has hashed `--sample-mib` MiB (default 64, at least one call), `--rounds` rounds (default 7) with the case order reversing every round (ABBA), and signing runs `--sign-iterations` (default 20,000) calls per round. Run it through `bench/s3-hash.sh` (stamp as above, `bench/s3-hash.jsonl`).

Record `sentinel-bench/s3-hash/1`: `rounds`, `sample_mib`, `order`, `results[]` (`bytes`, `case`, `ns_per_call` one per round, `median_ns_per_call`, `min_ns_per_call`, `max_ns_per_call`, `mib_per_s_median`) and `sign {iterations_per_round, ns_per_call, median_ns_per_call, min_ns_per_call, max_ns_per_call}`. The figures are CPU and memory bandwidth of the host named in the stamp; they are not comparable across hosts.

Record: [`bench/s3-hash.jsonl`](../bench/s3-hash.jsonl), captured 2026-12-07 on quiet `reference-host` at commit `47f98ef` with uncommitted changes to tracked files (`dirty: true`), so the exact build cannot be reproduced. For a 16 MiB payload, SHA-256 ran at 1,481 MiB/s (10.80 ms), MD5 at 533 MiB/s (29.99 ms), the one-walk pair at 394 MiB/s (40.64 ms) and the two-pass alternative at 387 MiB/s (41.34 ms); signing one PutObject header set cost 2.44 µs median. At 4 KiB the one-walk and two-pass forms are noise-level equals (10.2 µs and 10.1 µs), while at large payloads the one-walk form is ahead but memory-bandwidth-bound.

## S3 delete batching

`crates/sentinel-s3/tests/delete_batch.rs` measures the round-trip bound the replicator removes with `DeleteObjects`: a scripted loopback server answers every request after `SENTINEL_S3_DELETE_BATCH_LATENCY_MS` (default 5 ms), and the ignored test deletes `SENTINEL_S3_DELETE_BATCH_KEYS` keys (default 64) once with one `DELETE` each and once with one batch request, shuffling the mode order in each round. This is not a hosted-S3 measurement; it isolates the per-request latency floor under Sentinel's own client. Record: [`bench/s3-delete-batch.jsonl`](../bench/s3-delete-batch.jsonl), captured on quiet `reference-host` at commit `79d9009`. Across three shuffled rounds, 64 single deletes took **345–362 ms** (64 requests) against **5.4–5.9 ms** (1 request) for the batch.

## Backup rehash cost

`backup::verify` rehashes the snapshot and every object and manifest it names ([backup](backup.md#verifying)); `backup::create` does the same while it copies. `crates/sentinel-store/examples/backup-rehash-bench.rs` measures that cost at configurable object counts: for each of `--counts` (default 100 and 1000) it builds a real store with that many distinct objects of `--object-bytes` bytes (default 1 MiB), takes one backup, then times `backup::verify` over `--rounds` rounds (default 5) in an order that reverses every round (ABBA), and, in the same round, a bare BLAKE3 read of the same object files in the backup. The bare read is the floor the rehash cannot beat; the difference (`median_overhead_ns`) is the snapshot hash, SQLite's `integrity_check` and the per-row work. Every verification must pass and check exactly the expected number of objects, or the bench fails rather than report a time. Setup is not timed. The datasets exist twice on disk (objects and the backup copy) and all counts coexist, so the bench refuses a combination above `--max-gib` (default 8) before writing anything, and removes everything it created under `--dir`. Run it through `bench/backup-rehash.sh` (stamp as above, `bench/backup-rehash.jsonl`).

Record `sentinel-bench/backup-rehash/1`: `object_bytes`, `rounds`, `order`, `cache` (always `warm-unless-dataset-exceeds-memory`: the bench does not drop the page cache, so a figure for a dataset smaller than memory is a warm-read figure; the cold-disk figure needs a dataset larger than memory) and `results[]` with `objects`, `dataset_bytes`, `verify_ns` and `floor_ns` (one per round), `median_verify_ns`, `min_verify_ns`, `max_verify_ns`, `median_floor_ns`, `median_verify_ns_per_object`, `median_overhead_ns` and `verify_mib_per_s_median`. The R04 drill's one-off verify figure (`bench/r04-backup-drill.jsonl`) is a different dataset and is not a series with this.

Record: [`bench/backup-rehash.jsonl`](../bench/backup-rehash.jsonl), captured 2026-12-07 on quiet `reference-host` at commit `47f98ef` with uncommitted changes to tracked files (`dirty: true`), so the exact build cannot be reproduced. Verifying 100 objects of 1 MiB cost **46.1 ms median** against a 33.2 ms bare-read floor (12.8 ms overhead, 2,171 MiB/s); 1,000 objects cost **268.1 ms** against a 238.8 ms floor (29.3 ms overhead, 3,730 MiB/s). Both datasets fit memory on that host, so these are warm-read figures.

## Digest-first artifact transfer

`crates/sentinel-worker/examples/digest-transfer-bench.rs` measures what stating an artifact's content before its bodies saves ([storage](storage.md#digest-first-publication)). It starts the real `Controller` on a loopback address, puts a counting TCP relay in front of it, connects two real worker sessions through that relay — one at protocol 11, which sends bodies, one at protocol 12, which offers digests — and drives `artifacts::capture` for a declared artifact of `--files` files of `--file-bytes` bytes (defaults 48 and 256 KiB, a 12 MiB artifact shaped like the pilots' outputs) published into one tenant over and over. Each mode is pinned to its worker by a `runs_on.labels` entry, so a sample cannot be measured on the wrong protocol. Every sample is preceded by an unmeasured publication of the same mode, and the window opens when the spec is served and closes when `capture` returns, so both modes pay the same scheduling and the same verdict transaction.

Record `sentinel-bench/digest-transfer/1`: `seq`, `round`, `position` (the sample's place in the realised order, 0 or 1), `mode` (`bodies` or `digest`), `files`, `file_bytes`, `artifact_bytes`, `link_bytes` (both directions through the relay during the window) and `ns`. A `digest` sample also carries `saved {link_bytes, ns}` against the `bodies` sample of its round. Run it through `bench/digest-transfer.sh`, which is `bench/micro-run.sh` over `bench/contracts/micro/digest-transfer.json` (ABBA per round, `seed` null because the order is fixed); a host whose kernel exposes no `/proc/pressure/cpu` cannot take a measured harness run, and `bench/digest-transfer-record.sh` is the path for it: it runs the same binary with the same arguments, stamps the build and host with `bench/stamp.sh`, and appends each line in the same envelope (`build`, `host`, `contract`, `ordering`, `conditions`) to the same file.

Record: [`bench/digest-transfer.jsonl`](../bench/digest-transfer.jsonl), 10 samples in 5 rounds, captured 2026-11-19.

| Item | Value |
|---|---|
| Host | `capy-loopback-cloud`, AMD EPYC, 2 vCPUs, 7.8 GiB RAM, kernel `6.1.158`, Ubuntu 24.04 container |
| Link | loopback only: the controller, the relay and both workers on one machine |
| Workload | 48 files × 256 KiB = 12 MiB per artifact, the same content published five times into one tenant |
| Build | `7d94824`, release, `dirty: false` |

| Mode | Link bytes | median | min | max |
|---|---|---|---|---|
| `bodies` (protocol 11) | 12,617,473 | 69.8 ms | 65.0 ms | 82.2 ms |
| `digest` (protocol 12) | 3,798 (one sample 3,844, a heartbeat inside the window) | 56.5 ms | 16.4 ms | 63.8 ms |
| saved | 12,613,675 (99.97 %) | 14.0 ms | 7.5 ms | 48.6 ms |

Interpretation, limited to what was measured:

- **The bytes are the win, and they are the whole point.** A repeated 12 MiB artifact crosses the link as 3.8 KiB instead of 12.6 MB: the offer and the answer, and nothing else. That is what a link's capacity is spent on in the pilot case, and it is what a slower or shared link would feel.
- **The time saving is real here but modest and host-sensitive.** Every paired difference in this record is positive (7.5–48.6 ms, median 14.0 ms of a 69.8 ms bodies publication), but a first run of the same binary, discarded before this record, put the pairs in both directions (−33.3 ms to +29.3 ms). On loopback the transfer is not the dominant cost of a publication: the fixed work (the begin/grant, offer/held and end/verdict round trips, the artifact's writer transaction and its fsync) dominates at this size. Digest-first also moves CPU work rather than removing it: the worker hashes each file once to offer it, and the controller hashes nothing it already holds. A larger artifact or a slower link is where the time saving would have to be measured, and neither was run.
- The spread is wide in both modes (65.0–82.2 ms against 16.4–63.8 ms) and is not a distribution of the transfer; it is the fixed costs plus the scheduler of one shared 2-vCPU container. Read the medians, not an individual sample.

### Repeat on the Part's verification host

Record: [`bench/e09-digest-transfer.jsonl`](../bench/e09-digest-transfer.jsonl), 10 samples in 5 rounds, captured
2026-11-19 with the same frozen arguments, through `bench/digest-transfer-record.sh` because the host exposes no
`/proc/pressure/cpu`.

| Item | Value |
|---|---|
| Host | `capy-verify-cloud`, AMD EPYC, 2 vCPUs, 7.8 GiB RAM, kernel `6.1.158`, Ubuntu 24.04 container |
| Link | loopback only: the controller, the relay and both workers on one machine |
| Workload | 48 files × 256 KiB = 12 MiB per artifact, the same content published five times into one tenant |
| Build | `3f743b8`, release, `dirty: false` |

| Mode | Link bytes | median | min | max |
|---|---|---|---|---|
| `bodies` (protocol 11) | 12,617,473 | 25.1 ms | 23.0 ms | 64.4 ms |
| `digest` (protocol 12) | 3,798 (one sample 3,826) | 6.1 ms | 5.8 ms | 7.6 ms |
| saved | 12,613,647 (99.97 %) | 19.3 ms | 15.3 ms | 58.3 ms |

- **The bytes repeat exactly; the time does not.** A repeated 12 MiB artifact crosses the link as 3.8 KiB, the figure
  the change is for. Every one of the five pairs saved time (15.3–58.3 ms), and the digest side is the steady one:
  six of its samples sit in 5.8–7.6 ms while the bodies samples range 23.0–64.4 ms, so the paired saving moves with
  how slow the same publication would have been with its bytes attached. The 58.3 ms pair is a 64.4 ms bodies
  sample, not a faster digest run. Read the medians and the pairs on a shared 2-vCPU container, not one sample.
- This is a second machine of the same shape as the record above, so the two are comparable in kind and not in
  series: they are separate files for that reason.

## Streaming artifact publication

`crates/sentinel-worker/examples/step-publication-bench.rs` measures what publishing an artifact behind a step saves ([storage](storage.md#streaming-publication)). It starts the real `Controller` on a loopback address, connects one real worker session, and drives the same `artifacts::StepPublications` the executor uses at a step's end: each sample publishes one declared artifact of `--files` files of `--file-bytes` bytes (defaults 48 and 1 MiB, a 48 MiB output shaped like the pilots') and models a later step of `--later-ms` (default 250). In mode `step` the publication starts when the first step ends and the later step runs while it uploads; in mode `finalize` the later step runs first and the publication follows it, which is what every artifact did before `when: step:<id>`. Both modes run the same capture, over the same files, through the same link, in ABBA order per round. The session asks for protocol 11 on purpose: every sample then sends every body, so both modes move the same bytes and what digest-first saves is not what this record measures.

Record `sentinel-bench/step-publication/1`: `seq`, `round`, `position` (the sample's place in the realised order), `mode` (`step` or `finalize`), `files`, `file_bytes`, `artifact_bytes`, `later_ns` (the modelled later step), `published_ns` (the publication's own window, from its first request to the link until the verdict came back) and `tail_ns` (everything after the first step ended). A `step` sample also carries `overlap_ns` (`min(published_ns, later_ns)`) and `saved {tail_ns}` against the `finalize` sample of its round. Run it through `bench/step-publication.sh`, which is `bench/micro-run.sh` over `bench/contracts/micro/step-publication.json` (ABBA per round, `seed` null because the order is fixed); a host whose kernel exposes no `/proc/pressure/cpu` takes the measured run through `bench/step-publication-record.sh`, which runs the same binary with the same arguments, stamps the build and host with `bench/stamp.sh`, and appends each line in the same envelope (`build`, `host`, `contract`, `ordering`, `conditions`).

Record: [`bench/step-publication.jsonl`](../bench/step-publication.jsonl), 10 samples in 5 rounds, captured 2026-11-19.

| Item | Value |
|---|---|
| Host | `capy-loopback-cloud`, AMD EPYC, 2 vCPUs, 7.8 GiB RAM, kernel `6.1.158`, Ubuntu 24.04 container |
| Link | loopback only: the controller and the worker on one machine |
| Workload | 48 files × 1 MiB = 48 MiB published once per sample; a 250 ms later step |
| Build | `419737e`, release, `dirty: false` |

| Mode | Publication | Tail after the first step ended |
|---|---|---|
| `step` (publishes behind the step) | 81.2 ms median (68.5–89.1) | 250.1 ms in every sample |
| `finalize` (publishes after the last step) | 79.6 ms median (73.9–82.5) | 329.9 ms median (324.2–332.9) |
| saved | | 79.8 ms median (74.1–82.8) |

Interpretation, limited to what was measured:

- **The whole publication fits inside the later step, in all five samples.** `overlap_ns` equals `published_ns` in every `step` sample, so the tail after the first step's end is exactly the later step (250.1 ms, its configured length) and the upload contributes nothing to it. The `finalize` samples carry the same publication on top of the same later step (329.9 ms median), which is the shape the tail had before this change.
- **The saving is the publication, not a fixed share of it.** It tracks `published_ns` per sample (74.1–82.8 ms saved against 68.5–89.1 ms published), so a slower link or a larger output moves the saving with the publication and the model here says nothing about either. What this fixture can show is that the tail no longer contains the upload at all; how much of the rest of a real job is left to overlap with is a property of that job's steps.
- **The publication that outlives the remaining steps only removes what it overlaps.** The bench models a later step longer than the publication on purpose. When the rest of the job is shorter, the residual stays in the finalization join, which is where every artifact's publication used to be; the change moves the start of the upload earlier, it does not make the bytes cheaper.
- 48 MiB in about 80 ms is a loopback figure for one store on the same machine, and the tail figures carry the scheduler of one shared 2-vCPU container: read the medians and the per-sample pairing, not an individual sample.

## Artifact download

`crates/sentinel-api/examples/archive-download-bench.rs` measures what a download costs
([storage](storage.md#whole-artifact-archives)). It publishes one artifact of `--files` files of `--file-bytes` bytes
(defaults 48 and 1 MiB, a 48 MiB artifact shaped like the pilots' outputs) into a temporary store, serves it from the
real `sentinel_api::Server` on loopback, and reads every response to its last byte. Three cases share one order: the
whole archive as `tar`, the whole archive as `zip`, and one entry through the objects route (what a short-lived link
redeems to). Time to first byte is recorded separately from the total, because a client that streams feels both, and
the archive is generated from the committed manifest as it streams, so no archive is staged on disk.

Record `sentinel-bench/archive-download/1`: `seq`, `round`, `position`, `case` (`tar`, `zip` or `entry`), `files`,
`file_bytes`, `artifact_bytes`, `bytes` (the response body's length, which is the manifest's entries plus the format's
headers), `ttfb_ns` (from the request to the first chunk the client reads) and `total_ns`. Run it through
`bench/archive-download.sh`, which is `bench/micro-run.sh` over `bench/contracts/micro/archive-download.json` (ABBA per
round over the three cases, `seed` null because the order is fixed); a host whose kernel exposes no
`/proc/pressure/cpu` takes it through `bench/archive-download-record.sh`, which stamps the build and host and states in
`lock` that no shared lock was taken.

Record: [`bench/archive-download.jsonl`](../bench/archive-download.jsonl), 30 samples in 5 rounds, captured
2026-11-19.

| Item | Value |
|---|---|
| Host | `capy-verify-cloud`, AMD EPYC, 2 vCPUs, 7.8 GiB RAM, kernel `6.1.158`, Ubuntu 24.04 container |
| Link | loopback only: the client, the API and the store on one machine |
| Workload | 48 files × 1 MiB = 48 MiB per artifact, every response read whole |
| Build | `3f743b8`, release, `dirty: false` |

| Case | n | Body | First byte (median, range) | Total (median, range) | Throughput (median, range) |
|---|---|---|---|---|---|
| `tar` | 10 | 50,357,248 B | 0.27 ms (0.23–0.41) | 50.4 ms (40.3–54.0) | 953 MiB/s (889–1,193) |
| `zip` | 10 | 50,337,622 B | 0.25 ms (0.13–0.33) | 47.4 ms (41.5–53.9) | 1,013 MiB/s (890–1,155) |
| `entry` | 10 | 1,048,576 B | 0.17 ms (0.10–0.29) | 1.1 ms (1.0–1.2) | 923 MiB/s (805–1,031) |

Interpretation, limited to what was measured:

- **A download starts before any entry is sent.** The first byte of a 48 MiB archive arrives within half a
  millisecond in every one of the twenty archive samples (worst 0.41 ms), because the response is the manifest plus a
  reused header buffer: nothing is assembled to answer. That is the property a browser or a CLI writing to a file
  depends on, and it is the one the 100 ms gate in [storage](storage.md#whole-artifact-archives) bounds, with about
  three orders of magnitude to spare on this host.
- **The archive is a hashing copy, not an assembly.** 48 MiB moves at 0.9–1.0 GiB/s median for both formats here, so
  the headers, the per-entry BLAKE3 pass and the socket are what a plain loopback copy would leave. The figures say
  nothing about a link between two hosts, which is where a real download's bytes are spent.
- **The two formats are within the container's variance of each other.** `zip` carries a CRC-32 pass beside the BLAKE3
  one and a central directory at the end, yet this record puts it 6 % ahead of `tar` on the median; captures of this
  harness on this host have put them either way round, so neither format's figure should be read on its own. Both
  stream, and neither is staged on disk.
- **One entry is cheaper than an archive only in proportion.** A 1 MiB entry takes 1.1 ms median against 50.4 ms for
  48 MiB. Its 1.0–1.2 ms spread says the object read and the response are a small part of a fixed cost the container
  imposes, which is why an individual sample is not a figure.
- These are warm-page-cache loopback figures for one store on one machine, taken on a 2-vCPU container. Nothing here
  measures a cold disk, an evicted object streamed back from the external copy, or a link with latency.

## Micro-contract benches

The in-process benches (log-ack, checks-lane, s3-hash, backup-rehash, digest-transfer, step-publication, archive-download, auth-cost, store-cost, spawn-cost, the `sentinel-bench` no-op interleave, `f07-storage`, `k02-cache-clone`, the ignored measurement tests and M06) are frozen by a **micro contract**, `bench/contracts/micro/<id>.json`, format `sentinel.bench-micro-contract/1`. It sits beside `sentinel.bench-contract/1` (container lanes run by `sentinel-bench --contract`) and shares its `format`, `id`, `revision`, `reference_host` and the 5 percent start-pressure bound; an in-process bench has no image, source or lane to pin. A contract names the `harness` (an `example` binary, or a `script`, with the `build` command), `run.args` (the frozen arguments), `run.smoke_args` (and `smoke_env`) for the tiny run, the `ordering` (`abba`, `shuffle` or `single`, with `seed` null for a bench that has no random choice, stated explicitly, or `{env, recorded_as}` for one that shuffles from a seed), `quiet_start.max_cpu_pressure_avg60`, and the `record` (`schema`, `out`, `own_stamp` for `sentinel-bench`, which stamps itself, and `from_stdout` for a script harness that prints its records on stdout and has the runner stamp them; the other script harnesses, `f07-storage.sh` and `k02-cache-clone.sh`, write their own stamped records and the runner only takes the lock and checks the host).

`bench/micro-run.sh bench/contracts/micro/<id>.json [--smoke] [--unproven-quiet-start] [--out FILE] [--dir DIR] [-- extra bench args]` is the only runner (the per-bench `bench/<id>.sh` scripts are three-line wrappers around it). A measured run does these things in this order, and measures nothing when one refuses: validate the contract (exit 2 names the field); stamp the build and host with `benchstamp.py` (a commit and an anonymized `SENTINEL_BENCH_HOST_LABEL` are required); check `reference_host` when the contract names one; take the shared lock (see [Benchmark lock](#b09-reliability-and-performance-scenarios-and-the-regression-gate)) and record the wait; refuse unless CPU pressure avg60 is below the contract's bound; run the bench; and append the stamped records only when the bench exits 0 and every line carries the contract's schema. A record gains `contract {id, revision, sha256}`, `ordering`, `conditions {start, end}` (pressure, load average, steal) and `lock {path, waited_ns}`. The file is appended to and never truncated. Exit codes: 2 for a contract or argument problem, 3 for a host, quiet-host or label refusal, 75 for "pending" (below; a bench that exits 75 itself, as a test does when it skipped, is pending too and appends nothing), otherwise the bench's own status. `python3 bench/micro_contract.py check <contract>` validates one without running it.

**Smoke.** `--smoke` runs the same bench with `run.smoke_args` (about ten seconds; `f07-storage` and `k02-cache-clone` about a minute) under `nice -n 19 ionice -c3`, with scratch under `/var/tmp`. It takes no lock and no quiet host, so it can run beside other work, but it exits 75, **pending**, when CPU pressure avg10 is above 25 or a measurement holds the lock, and it refuses an `--out` inside `bench/`. Its records carry `"smoke": true` and the hygiene test rejects a committed record that does. A smoke run proves the harness runs and its record has the shape the contract names; it is never a baseline.

**Unmeasured is absent.** A field a bench could not measure is absent from its record, never zero, and a bench whose operation did not do what it names (a login that was not rejected, a checkpoint that did not run) fails instead of reporting a time.

**A host that cannot prove a quiet start.** A kernel without `/proc/pressure/cpu` (a container, most cloud machines) cannot answer the quiet-start check, and `bench/micro-run.sh` refuses a measured run there, so no micro bench could be recorded at all on such a machine. `--unproven-quiet-start` records the run instead: the lock, the stamp and the conditions still apply, and every line carries `"quiet_start": "unverified"`. A host whose pressure *is* readable but at or above the bound still refuses, because that is a busy host rather than an unprovable one, and the flag is refused with `--smoke`, which measures nothing. A record carrying `quiet_start: unverified` is evidence of a shape and an order of magnitude: it is never a baseline, and a quiet verification host's record belongs in its own run of the same contract.

## Auth and credential cost

`crates/sentinel-store/examples/auth-cost-bench.rs` times the paths [local authentication](local-authentication.md) and [API credentials](api-credentials.md) price: Argon2id `hash`, and `verify` of the right and of a wrong password (`sentinel_auth::password`); session validation (`local_auth::authenticate`) on a reader connection already checked out (`session_validate_conn`, the query alone), through `Store::read` (`session_validate_store_read`, which adds the reader checkout) and for an unknown token (`session_validate_miss`); the four login outcomes (`login_accepted`, `login_rejected` under a policy whose lock-out threshold cannot be reached, `login_locked`, `login_unknown_username`); and API-credential validation (`token_validate_hit`, `_unknown`, `_expired`, through `Store::read`) and issuance (`token_issue`, a writer transaction and its audit row). The store opens with `Durability::Full`, as the server does; the store logic sees a fixed instant, so a run does not depend on the date.

Each round runs every operation once, `--iterations` calls for the cheap ones and `--argon-iterations` for the Argon2 and login ones, and the operation order reverses every round (ABBA). The credentials, the picks among them (seeded by `--seed`, which the record carries) and the names are prepared before a timer starts; every outcome is checked after the timer stops; three untimed warm-up calls per operation come first (`warmups` in the record). The clock is `Instant`, and `timer_floor_ns` records its own cost, because the cheapest operations are a few ticks. Record `sentinel-bench/auth-cost/1`: `seed`, `rounds`, `iterations`, `argon_iterations`, `sessions`, `tokens`, `durability`, `argon2 {algorithm, version, m_kib, t, p}` (read back from the stored PHC string, not assumed), `order`, and `results[]` with `op`, `calls_per_round`, `samples`, `round_median_ns`, `min_ns`, `median_ns`, `p95_ns`, `p99_ns`, `p95_is_max`, `p99_is_max` and `max_ns`; the login and `token_issue` entries add `audit_rows_added`, because an unknown or locked login coalesces its audit rows and the cost of that path includes how many it wrote. Run it through `bench/auth-cost.sh` (contract `auth-cost`); `crates/sentinel-store/tests/auth_cost_harness.rs` runs the built example at tiny sizes and checks the record.

Record: [`bench/auth-cost.jsonl`](../bench/auth-cost.jsonl), one quiet `reference-host` line captured 2026-12-07 at commit `79674e6`, 5 ABBA rounds, seed 1, start CPU pressure avg60 0.95 %, with the shared verification lock held. Argon2id at the stored OWASP profile (19 MiB, t=2, p=1) costs 20.98 ms median / 26.36 ms p95 to hash, 20.17/24.95 ms to verify an accepted password and 21.34/24.65 ms to verify a rejected one. Session validation costs 1.90/2.91 µs on the held connection, 2.06/2.92 µs through `Store::read` and 1.56/2.16 µs for an unknown token. The four login outcomes are 23.75/28.44 ms accepted, 22.49/30.23 ms rejected, 20.19/25.49 ms locked and 20.35/25.31 ms for an unknown username. API-credential validation is 2.16/4.00 µs for a hit, 1.59/1.98 µs unknown and 1.64/2.28 µs expired; issuing one with its durable audit row costs 0.994/1.757 ms.

## Store cost

`crates/sentinel-store/examples/store-cost-bench.rs` measures three maintenance paths on a real `Store` under `--dir`, one fresh store per mode, and on request (`--modes statements`, not part of the contract) the prepared-statement cache: one job's life with the passes beside it on the writer and the matching reads on a reader, once per cache size in `--caches`, with the distinct statements each connection keeps, their bytes and the time of a cycle without its commits. `reapply` runs `retention::reapply_step` to completion over `--rows` released attempts and as many runner-mode artifacts once per batch size of `--batches` and once unbatched (a batch of the whole table); each batch is a writer transaction, so the longest step is the longest the single writer is held, and the record carries the step count, the total, the longest step and the `EXPLAIN QUERY PLAN` text of the bound and update statements. `checkpoint` times `Store::checkpoint` after `--wal-rows` rows of writes, with no reader and with each count of `--readers` read transactions that began before the writes and stay open; a blocked checkpoint is `partial` after the store's own 200 ms budget, and the record counts both outcomes. `capacity` times `dispatch::free_capacity` for a worker with one live attempt beside each of `--history` released attempts, to show whether the read grows with history. The big tables are built by copying one real attempt row and one real artifact row, whatever the schemas' columns are, so a migration that adds a column does not break the bench. `--max-gib` refuses a combination whose estimated size is above it before anything is written. Record `sentinel-bench/store-cost/1`; run it through `bench/store-cost.sh` (contract `store-cost`).

Record: [`bench/store-cost.jsonl`](../bench/store-cost.jsonl), latest line in 5 rounds, captured 2026-12-07 on quiet `reference-host` at commit `158879c` with start CPU pressure avg60 1.35 % and the shared verification lock held. The older `quiet_start: unverified` line stays in the file as history, not as the baseline.

| Item | Value |
|---|---|
| Host | `reference-host`, AMD EPYC 9645, 12 vCPUs, 31 GiB RAM, kernel `7.0.0-42-generic`, ext4 |
| Build | `158879c`, release, `dirty: false` |
| Workload | 100,000 attempts plus 100,000 artifacts, batches 64/512/8192 and unbatched, 2,000 WAL rows, history 1,000/10,000/100,000, seed 1 |

| `reapply` batch | Steps | Total (median) | Longest step (median) |
|---|---:|---:|---:|
| 64 | 3,126 | 5,377 ms | 14.6 ms |
| 512 | 392 | 1,763 ms | 25.0 ms |
| 8,192 | 26 | 1,110 ms | 97.9 ms |
| unbatched | 4 | 864 ms | 631.2 ms |

| `checkpoint` | Complete | Partial | Median |
|---|---:|---:|---:|
| no open reader | 5 | 0 | 11.9 ms |
| 1 reader holding a snapshot | 0 | 5 | 201.6 ms (the budget) |
| 4 readers holding snapshots | 0 | 5 | 201.6 ms (the budget) |

| `capacity`, released attempts on the host | Median | p95 | Samples |
|---|---:|---:|---:|
| 1,000 | 4.9 µs | 7.7 µs | 10,000 |
| 10,000 | 6.7 µs | 7.5 µs | 10,000 |
| 100,000 | 6.7 µs | 10.0 µs | 10,000 |

Interpretation, limited to what was measured:

- **Batching the re-apply buys writer hold time and spends wall time.** On this host 100,000 attempts plus 100,000 artifacts cost 5.38 s at 64 rows per transaction against 864 ms in one transaction per phase; 8,192-row batches cost 1.11 s while bounding a writer hold at 97.9 ms instead of 631.2 ms. The record carries the migration-49 index plans: both the cursor and update are keyed searches of `attempts_log_reapply` / `artifacts_reapply`, not table scans.
- **A checkpoint behind a reader is the budget, not a slower checkpoint.** With no reader it completes in 11.9 ms; with one it is `partial` at the store's own 200 ms bound every time because the reader's snapshot pins WAL frames it still needs. Four readers do not change that outcome.
- **No capacity-read growth with history is established.** The medians move within 4.9–6.7 µs and the 100,000-row p95 is lower than the smaller histories'. Read the query as a few-microsecond dispatch cost on this host; the earlier claim of mild growth came from the unverified record and is not carried forward.

## Advanced I/O, allocator, snapshot and boot candidates: profiled, not taken

[The plan](../plan.md#12-performance-targets-and-evidence) admits io_uring, a custom allocator, a filesystem snapshot backend and an optimized kernel only when each improves a **measured** bottleneck while keeping its portability and operation cost. This section is the profile that decision rests on, so the next reader starts from numbers rather than from the list. Nothing here changed product code: every candidate below was priced against a recorded or probed cost, and none of them recovered enough to pay for its maintenance or its correctness surface.

**Method.** Existing records first — the [digest-first transfer](#digest-first-artifact-transfer) bytes and times (E02's own change, already in the tree), the [latency budgets](latency-budgets.md) end to end, the K02 cache-clone `reflink` and `copy` modes, and the microVM boot and restore figures in [`bench/m02-boot.jsonl`](../bench/m02-boot.jsonl) (Firecracker: 120 ms cold, 12 ms from a snapshot, 200 samples each, on `kvm-host`). Then two of this repository's own harnesses, recorded on the host this was profiled on: [`bench/log-ack.jsonl`](../bench/log-ack.jsonl) for the controller's per-frame log cost and [`bench/store-cost.jsonl`](../bench/store-cost.jsonl) for the store writer under a history workload. Then two one-off probes whose harnesses are deliberately **not** in the tree, because the changes they would justify were rejected — their method is stated here so anyone can repeat it rather than trust them: the worker's per-frame log append (20,000 frames of 256 bytes per round, 5 rounds, `Spool::append` against the same `encode_frame` + `write_all` with no seek), the redactor's per-chunk cost (`Redactor::apply` over the same frames with one registered secret, present and absent), and the boot path (`Store::open` on a fresh database, on an existing one, and the migrations alone, 9 rounds, medians reported).

**Host.** `capy-cloud-i13`, AMD EPYC, 4 vCPUs, 15 GiB RAM, kernel `6.1.158`, overlayfs on ext4, Ubuntu 24.04 container, 2026-11-20, build `6ad1699`. It has no `/proc/pressure/cpu`, so the two recorded runs carry `quiet_start: unverified` and no figure here is a baseline on a quiet host. Its `fdatasync` is slow (173–456 µs, in the log-ack record), which matters for every share below: on a host with a faster journal the same code spends proportionally *more* time in the write and encode, and every ratio quoted here moves in the candidate's favour by at most the amounts shown.

### What the records say the per-frame cost is made of

| Path | Per-frame cost | What the durability boundary takes | What is left to tighten |
|---|---|---|---|
| Controller log store, 64-frame batch (the session's `LOG_SYNC_FRAMES`) | 8.2 µs | 5.1 µs (one `fdatasync` per 64 frames) | one 256-byte `write` and a `memchr` line count — `strace -c` shows exactly one `write` per frame |
| Worker log spool append, 256-byte frame | 2.5 µs | not in the append: the pipe syncs every 32 frames (`SYNC_EVERY`), so at this host's `fdatasync` cost, the same syscall [the log-ack record](#log-ack-batching) times at 173–456 µs, one frame in 32 carries 5–14 µs of sync | 0.33 µs of redundant `lseek`, and the encode |

Two figures from the probes, on the same box: `Spool::append` costs 2,510 ns a frame against 2,178 ns for the same encode and write without its `seek(SeekFrom::End)`, so the seek is 332 ns, 13 % of the append and about 3 % of a frame once the 32-frame sync is counted beside it (9.5 µs at the median `fdatasync` the log-ack record times); `Redactor::apply` costs 279 ns a chunk with no match and 322 ns with one, against 3 ns for the copy it is layered on. The boot path: a fresh `Store::open` is 454 ms and is entirely the migration chain (459 ms for the migrations alone, one durable transaction each), an existing store reopens in 4.4 ms, and `LogStore::open` takes 0.57 ms.

### Candidates and why each was not taken

**io_uring (or any async submission layer) for the log and object writes.** Rejected on cost with nothing to recover: both durable paths spend most of a frame inside `fdatasync`, which async submission does not shorten — the sync is the correctness boundary (one `LogAck` per burst covers exactly what was synced), not a scheduling artefact. What is left per frame is a single small `write`, which io_uring's submission queue can only batch behind the same fsync. The price is a Linux-only layer beneath `std::fs` in the worker and store, and a second I/O path for SQLite (whose calls go through `rusqlite` and the store's own VFS in `open_on_vfs`), doubled everywhere the two must agree. Maintenance: a kernel-version floor and a Windows/macOS fallback that would never be exercised by the tests on this project's hosts.

**A custom global allocator (mimalloc/jemalloc).** Rejected because no measured path is allocation-bound. The per-frame log path allocates once per chunk — the redactor's output buffer, 279 ns — and the store's frames are encoded into a reused scratch buffer with no allocation. The paths where this repository spends time are the durable ones, and the allocator is not in them. Cost, if it were taken: a new dependency in `Cargo.toml` and `Cargo.lock`, a licence and `cargo-deny` review, and a platform matrix (the allocator's own build for the arm64 worker and for Windows builds of the CLI) that has to keep working for a number that this profile does not show.

**Batching the controller's per-frame segment write (a buffer flushed at `LogStore::sync`).** Measured ceiling, rejected on semantics: at the 64-frame cadence the frame's own write is under a third of its 8.2 µs, so the most it could recover is roughly 2 µs a frame, and it would move a frame's visibility from "written to the page cache" to "its burst synced", which is the mechanism behind the [log capture → visible budget](latency-budgets.md) — a budget this host cannot re-verify (it needs a deployed controller and worker, a TLS link and a repository). Trading a budget that cannot be re-measured here for a few microseconds is not a win that can be defended.

**Dropping the worker spool's redundant `lseek` (or writing positionally, `pwrite`/`O_APPEND`).** The one candidate where the profile shows a real, repeatable saving: 332 ns a frame, 13 % of `Spool::append`, measured over 5 rounds of 20,000 appends. Rejected on where it lands rather than on whether it is real: the pipe syncs every 32 frames, so at this host's `fdatasync` cost one frame in 32 carries 5–14 µs of sync against its 2.5 µs append, and the append is a few per cent of the log path and the log path is not on a latency budget (log capture → visible is 3.3 ms at the p50 of the 2026-10-22 records). Against that, the spool is the file a crash recovery resumes from: its write position is currently established by a `seek` per append, and the alternatives are an invariant ("every reader restores the end") that a future read path must keep, or a platform split (an append handle, which moves the position guarantee into the kernel at the price of the truncation the recovery path needs on a handle opened two ways, and which only helps where the platform implements append in the kernel rather than in the library). It is the change to take first if the worker's log CPU cost ever shows up in a budget; it is not worth the position discipline on a file whose torn tail costs the attempt's log.

**A filesystem snapshot or reflink backend for cache and workspace copies.** Not measurable here: this host's filesystem is overlayfs on ext4 with no reflink, so a fast path cannot be exercised. It is also not a new candidate: the cache path already selects reflink where the filesystem offers it and falls back to a copy whose cost the [K02 record](../bench/k02-cache-clone.jsonl) carries, and the restore-cost bound in [cache](cache.md#restore-private-views-of-immutable-generations) prices the copy case into the deadline. No change is proposed on evidence that cannot be taken on the host doing the work.

**Boot and restore.** Nothing to tighten on the evidence in the tree. A fresh store open is the migration chain, which costs one durable transaction per migration *by design* (an interrupted upgrade must be resumable at a known version), and happens once per deployment; an existing store reopens in 4.4 ms. The boot-only `kvm-host` record has Firecracker cold boot at 120 ms (153 ms with the unshare sandbox) and a snapshot restore at 12 ms, both 200 samples, and a 57 MiB idle PSS per microVM. The M06 worker-path record ([`m06-start.jsonl`](../bench/m06-start.jsonl), 200 starts per path on a quiet `kvm-host`) is the fuller start-to-first-process figure: p50/p95 279.6/302.6 ms cold and 94.0/103.6 ms restored, with guest-ready p95s of 274.8 and 82.8 ms. Neither path can be driven on a host without KVM.

### What this host could not measure

- **A quiet start on that container.** It exposes no `/proc/pressure/cpu`, so its lines say `quiet_start: unverified`; they are order-of-magnitude evidence only. The quiet `reference-host` records above now supersede them for baseline use.
- **Any end-to-end budget.** The [latency budgets](latency-budgets.md) need a deployed controller, a worker, a sealed credential and a bound repository. Nothing here says what any of these changes would do to a run's wall clock.
- **A link that is not loopback,** so no figure says what digest-first or a batched write saves across a real network.
- **Reflink or a filesystem with cheap snapshots,** and **microVM boot** (no KVM).
- **Windows and macOS,** where the spool's platform split and any allocator build would have to be verified.
- **The capacity query's plan,** which the store-cost record does not carry. The reference-host record establishes no growth with history; the plan behind that result is still not explained.

## Compiler and build-tool remote-cache protocols: profiled, not taken

Item I07 in the tracker admits an optional adapter that lets a compiler or build tool speak its own remote-cache protocol to Sentinel, "selected from actual I/O/compile profiles". This section is that profile, and its finding is that no committed record shows the condition an adapter would have to improve. Nothing here changed product code, and nothing here is newly measured: every figure is **recomputed from committed records**, named per table.

**What an adapter would have to win.** Sentinel already serves every candidate. A `class: compiler` or `class: downloads` entry materializes the tool's own directory — `GOCACHE`, `CARGO_TARGET_DIR`, `~/.m2`, `~/.gradle/caches`, `CCACHE_DIR` — into a private writable view, the tool does its own per-input invalidation inside it ([compiler state](cache.md#compiler-state)), and a worker with no local generation hydrates the whole sealed generation over the worker link ([remote hydration](cache.md#remote-hydration)). An adapter therefore does not give a tool a cache it lacks; it changes *what crosses the wire*: the tool's individual objects, keyed by the tool's own action hashes, instead of the whole namespace. Nor is it a bytes saving Sentinel lacks: a repeated artifact body never crosses the link because the store answers by digest ([digest-first transfer](#digest-first-artifact-transfer)), and a whole opted-in task is skipped rather than fetched ([task results](cache.md#task-results)). The difference exists in exactly one branch — a cold worker's first attempt on an entry — so an adapter is worth its protocol surface, its pinned-version fidelity and a new endpoint only when all of these hold:

1. On a **local hit** it costs no more than one bulk restore of the namespace, because that is the path every warm job takes and a per-object request path is strictly more work than one reflink or one bounded copy.
2. On a **cold worker** the objects a job actually needs are a small enough fraction of the namespace, or arrive fast enough, that per-object fetch beats hydrating the generation within the hydration budget.
3. The saving is large against the job it serves, not against a synthetic payload.

**Pilot cache state and cost.** Recomputed from the committed `pilots-ci` revision-4 records ([`bench/p14-pilot-cli.jsonl`](../bench/p14-pilot-cli.jsonl), [`bench/p14-pilot-ripgrep.jsonl`](../bench/p14-pilot-ripgrep.jsonl), [`bench/p14-pilot-gson.jsonl`](../bench/p14-pilot-gson.jsonl)), non-warmup samples, on `kvm-host` (AMD Ryzen 9 7900, 24 CPUs, 128 GiB, ext4 — `reflink: false` on every hit recorded). Medians across the hits of every lane:

| Lane | Entry | Class | Bytes | Files | Clone | Commit | Publish reuse |
|---|---|---|---|---|---|---|---|
| cli | `gocache` | compiler | 1,498.0 MB | 19,908 | 1,255.5 ms | 1,098.0 ms | 99.97 % |
| cli | `gomod` | downloads | 352.3 MB | 23,284 | 908.1 ms | 824.2 ms | 100.00 % |
| ripgrep | `target` | compiler | 1,438.0 MB | 831 | 739.7 ms | 980.0 ms | 84.8 % |
| ripgrep | `registry` | downloads | 50.6 MB | 2,084 | 95.4 ms | 41.2 ms | 99.9 % |
| gson | `m2` | downloads | 186.5 MB | 3,060 | 219.5 ms | 83.6 ms | — |

`lock_wait` sits beside `clone` in every record and is a median 6.5–32.3 ms per entry, so a clone is within a few per cent of the whole restore: the cli lane's two entries together restore in 2.10–2.28 s per run.

**Steps per run** (the sum of the run's jobs, so gson's figure is three JDK cells):

| Lane | Cold (n = 3) | Warm (n = 10) | Small edit (n = 5) |
|---|---|---|---|
| cli | 93.8 s (93.7–94.4) | 56.3 s (55.9–56.8) | 56.4 s (56.1–56.4) |
| ripgrep | 20.5 s (20.3–20.9) | 17.7 s (17.5–17.7) | 17.8 s (17.6–18.1) |
| gson | 190.8 s (184.8–197.8) | 112.2 s (111.2–114.4) | 112.0 s (111.8–112.7) |

The ripgrep small-edit figure is **withdrawn**: its `target` entry was restored newer than the edited source, so Cargo could keep the output of the old one. The cli figure stands (Go compares content), and so does gson's (it keeps no build output).

**What this says about each candidate.** The three pilots' upstream workflows use each tool's own local store — `GOCACHE`, the cargo target directory, the Maven local repository — and the committed pipelines hand those same directories to Sentinel as cache paths ([pilot workloads](pilot-repositories.md#conversion-contract)); none of them uses a remote-cache protocol at all. So the candidates below are proposals against a workload that has not shown a need for one.

- **`GOCACHEPROG`.** Structurally the best-fitting candidate: it is a local program protocol on the tool's own standard streams, so it needs no endpoint reachable from the sandbox. Against the record above it loses on both counted branches. On a local hit it replaces a 1.26 s restore of 19,908 files with one program round trip per object lookup, for the thousands of objects a `go test -race ./...` of this lane resolves. On a cold worker it would fetch the same objects over the link that the generation bundle already carries, one at a time, so it can only be slower than the one bundled transfer whose bytes are the entry's own 1.50 GB.
- **sccache (WebDAV, S3, Redis), ccache `remote_storage`, a Gradle build-cache node.** All of these are read at *object* granularity by a process inside the job, and the ripgrep lane is the record that would have to justify one — its `target` entry is 1,438.0 MB in 831 files, restoring in 739.7 ms. There is no ratio in that figure to exploit by fetching objects instead of the namespace.
- **Bazel remote cache (HTTP or the gRPC REAPI).** Same objection, at the largest protocol surface of the set, and no pilot workload uses Bazel. The action cache is exactly the "declared complete inputs" contract [performance research](performance-research.md#bazel-dependency-aware-action-reuse) warns against inferring, so its value would be the action-level reuse that result reuse already provides for opted-in jobs ([task results](cache.md#task-results)) rather than per-object transfer.

**The scope cost is the one runner mode already pays, for a client that has no alternative.** [The Actions cache and artifact endpoint](actions-cache.md) is a cache service a job reaches from inside its sandbox: a certificate authority minted per sandbox, a resolver that answers two names and refuses every other, a listener bound per lease, and a tenant/repository/trust/platform boundary taken from that lease rather than from the request. It exists because `actions/cache` has no mode that writes to a directory the worker prepared — interception is the only way to serve that client at all. Every candidate in this section has the other mode, and the committed pipelines already use it, so an adapter would buy object-level granularity for a client that can be pointed at a directory and pay that whole surface a second time: the same CA, resolver, lease-derived scope and refusal-never-forward rule, in front of a store the compiler's own keys address. That is the cost the item's scope condition names, and the records above show no branch where paying it recovers time.

### What the records do show about builder state and dedup

Both mechanisms the item pairs with the adapters are measurably working, so the item's other half has nothing to improve either:

- **Compiler state persists across edits through the stem namespace.** The cli lane's `gocache` entry accumulates across restore/publish cycles — 1,495.5 MB and 17,521 files on the first warm hit, 1,511.0 MB and 22,386 files on the last small-edit — and its restore grows only from 1.18 s to 1.31 s over that span. A one-line edit costs nothing extra: small-edit steps (56.1–56.4 s) match warm (55.9–56.8 s), because the compiler decides per input inside the namespace rather than the outer key invalidating it ([compiler state](cache.md#compiler-state)).
- **Publication dedups by digest, and the pilots are its best case.** Re-staging 1.50 GB of compiler state on every run writes 0.4–3.3 MB of new bytes: 99.97 % of the cli `gocache` generation is reused by hardlink from the source generation, and the whole commit costs 1.098 s median. The ripgrep `target` entry reuses 84.8 %, which is the honest lower end — its publishes carry a wider changed set per run.
- **The restore is a byte copy on every recorded hit.** `reflink` is `false` throughout, so each hit copies 1.4–1.9 GB (ripgrep's 1,438.0 MB in 831 files at 1.9 GB/s, cli's 1.50 GB in 19,908 files at 1.2 GB/s). A reflink filesystem would make those restores near-free, which is the [I13 candidate](#advanced-io-allocator-snapshot-and-boot-candidates-profiled-not-taken) already declined on the ground that no host here offers one; it is a storage-backend question, not a protocol one.
- **The pilots' compiler namespaces are already at the scale where hydration is bounded by its budget, not by the link.** [Remote hydration](cache.md#remote-hydration) spends at most `min(5 s, job timeout / 4)` (`remote::BUDGET_MAX`). The only hydration figure in the tree is 256 MiB in 367 and 430 ms medians on the staging-write path, and 792 and 1,229 ms including the write-back ([`bench/b04-transfer-copies.jsonl`](../bench/b04-transfer-copies.jsonl), a WSL2 development machine over loopback). Scaling those rates — an extrapolation, not a measurement — 1.50 GB would take 2.2–2.5 s without the write-back and 4.6–7.2 s with it, so a cold worker's first attempt on the cli lane's `gocache` entry is at or past the budget. That is a fact about the budget and the entry size, and it is the one open question this profile found; no adapter answers it, because the same bytes have to cross the link either way.

**The pilots do attempt hydrations, and no committed record says what they spent.** Of the 21 cold cache entries in these records, 12 answer `absent` and 9 answer `unavailable`. An entry with no local generation answers `absent`; the other path to `unavailable` there is a [remote hydration](cache.md#remote-hydration) that did not complete — `Hydro::Refused` and a transfer past its deadline both answer it (`remote.rs`'s `TRANSFER_MISS`) — so the pilots do reach for the controller's store, and nine recorded attempts did not finish. What each cost is absent because the field did not exist when they ran: attempt summary format 7 appends `remote_ns`, `remote_bytes` and `remote_from` to the cache record ([compatibility](compatibility.md)), and the records above are format 6 or earlier and are not back-filled. So branch 2 of the criteria is answerable from here on — the pilot harness stores the cache array verbatim, so one re-run of a lane reports what every transfer of that run spent — and it is unanswered in every number on this page. The hit and cross-worker miss rates are the other half, and the committed B05 cells ([`bench/b05-real.jsonl`](../bench/b05-real.jsonl)) do not answer them: they time restores and publications on one host and hold no hydration.

### What this profile could not establish

- **A cold-worker hydration at pilot scale.** No record hydrates a 1.4–1.5 GB entry over any link, loopback or real, so the extrapolation above is arithmetic on a 256 MiB synthetic payload.
- **Cache-usefulness rates.** The B05 cells say what a hit costs, not how often one happens, so nothing here says how often a pilot job lands on a worker without the generation it needs — the frequency that decides whether branch 2 of the criteria is ever taken.
- **A protocol the pilots' tools would actually call.** None of the three upstream workflows uses a remote-cache protocol; the evidence that one would be used is absent rather than negative.
- **A hydration's cost in the records already committed.** Attempt summary format 7 carries it now, but the committed pilot records predate the field and are not back-filled, so their nine aborted transfers are known only to have happened. Measuring them needs a re-run of a lane against a worker and controller at this release, which this box cannot do: the lanes need egress, the pilots' mirrors and the reference host.
- **A reflink host,** and this machine's own figures: the tables are recomputed from `kvm-host` records, and nothing was measured on the host that wrote this section.

## Spawn cost

`crates/sentinel-git/examples/spawn-cost-bench.rs` measures what `sentinel_git::die_with_parent` ([executor](executor.md)) costs a helper spawn. The hook is a `pre_exec` closure, so a `Command` that has it is spawned by `fork` where one without is spawned by `posix_spawn`, and `fork` costs more the more memory the parent has resident. The bench spawns and waits for `true` from a parent with 0, 64 and 512 MiB resident (`--resident-mib`, touched page by page) in three variants: `plain`, `pre_exec_noop` (the `fork` path alone) and `die_with_parent` (adding the `prctl` and the `getppid` check). The sizes and variants reverse their order every round. Record `sentinel-bench/spawn-cost/1`; run it through `bench/spawn-cost.sh`. The `PR_SET_PDEATHSIG` behavior itself (a killed parent kills the helper) is still not covered by a test of its own.

Record: [`bench/spawn-cost.jsonl`](../bench/spawn-cost.jsonl), one quiet `reference-host` line captured 2026-12-07 at commit `79674e6`, 5 ABBA rounds of 200 spawn-and-wait calls per cell, start CPU pressure avg60 1.22 %, with the shared verification lock held. Median / p95 spawn costs were 489/674 µs plain, 609/833 µs with a no-op `pre_exec` and 574/765 µs with `die_with_parent` at 0 MiB resident; 467/633 µs plain, 2.05/6.80 ms no-op and 2.20/6.69 ms `die_with_parent` at 64 MiB; and 485/829 µs plain, 26.50/33.67 ms no-op and 27.63/35.87 ms `die_with_parent` at 512 MiB. The dominant cost is therefore the forced `fork` scaling with resident memory; the real hook adds about 153 µs median at 64 MiB and 1.13 ms at 512 MiB over the no-op hook, with the 0 MiB difference inside the run-to-run inversion.

## Ignored measurement tests

Some measurements are `#[ignore]`d tests that print their own report: the 10k-job load (`q09-fleet-load`, `sentinel-store` `fleet_load`), the queue listing (`queue-explain`), the backup and restore drill (`backup-drill`, with `SENTINEL_DRILL_DIR` and `SENTINEL_DRILL_BIG`; the 100 GiB objective needs three times that in free disk), the cache transfer cost (`remote-cost`, with `SENTINEL_REMOTE_COST_DIR`) and the live Tailcat helper (`tailcat-live`, which needs a pinned Tailcat build in `SENTINEL_TAILCAT_LIVE` and rootful Podman). `bench/run-ignored.sh PACKAGE TEST_TARGET TEST_NAME`, the script harness of those contracts, runs one under `cargo test --release --locked -- --ignored --nocapture --exact`, keeps the stdout lines that start with `{` as `reports`, and prints one `sentinel-bench/ignored-test/1` record with the outcome and the monotonic time of the whole `cargo test`, which the runner then stamps and appends. It removes `SENTINEL_BENCH_OUT` from the test's environment, because the load tests append an unstamped line to that file. It prints nothing and exits non-zero when the test failed or did not run exactly once, and exits 75 (pending) when the test skipped itself, since a skipped test measured nothing. `--smoke` only checks that the test target lists the test as ignored. [`bench/queue-explain.jsonl`](../bench/queue-explain.jsonl), [`bench/q09-fleet-load.jsonl`](../bench/q09-fleet-load.jsonl), [`bench/tailcat-live.jsonl`](../bench/tailcat-live.jsonl), [`bench/tailcat-handoff.jsonl`](../bench/tailcat-handoff.jsonl) and [`bench/remote-cost.jsonl`](../bench/remote-cost.jsonl) are committed; the backup-drill comparison is committed at [`bench/r04-backup-drill.jsonl`](../bench/r04-backup-drill.jsonl).

## B05 matrix and its smoke profile

`bench/b05-cache.sh` runs the B05 cache-usefulness matrix and `bench/b05-workloads.sh` the real-toolchain workloads (see [cache](cache.md)). The rebuild half is committed at [`bench/b05-rebuild.jsonl`](../bench/b05-rebuild.jsonl): 51 timed records and 10 tree records on `reference-host` at commit `6483fba` (clean), which was not quiet (36 of the 51 started at a CPU pressure avg60 above 4), seed `1796646719544074440-2614720`, three shuffled repetitions of each language. Median cold/downloads-only/warm job times are Go 21.58/15.23/0.25 s, Rust 23.68/22.17/0.21 s, JavaScript 4.65/3.15/1.45 s, Python 19.39/17.18/0.73 s, Java 15.81/4.78/4.05 s, and the custom 628 MB tree 16.84 s cold against 0.01 s warm (custom has no separate dependency state). These are rebuild costs for the [costly-hit comparison](cache.md#measured-usefulness), not cache-cell measurements. Both scripts stamp every record with `bench/stamp.sh`, take the shared lock, shuffle the order of their cells from `SHUF_SEED` (recorded as `shuffle_seed`, with the cell's `position` and `pass`; `PASSES` repeats the matrix), and count a failed cell: the matrix exits 1 and names the failed shapes instead of ending on the cleanup command's status. The **smoke profile** (`--profile smoke`) runs the same cells at tiny sizes, in a scratch tree, with no lock and no quiet host (it exits 75 when the host is busy), refuses an `OUT` inside `bench/`, leaves out `reflink-up` and `reflink-down`, and marks every record `"smoke": true`. `B05_DATA` moves the workload data directory and `B05_TOOLS` names a directory of toolchain stand-ins whose `bin/` is put first on `PATH`; `bench/fake/b05/` holds stubs for `go`, `cargo`, `rustc`, `node`, `npm`, `npx`, `mvn`, `java` and `pip` that log their calls, create the directories a real run would, and fail the way a real one does offline with an empty cache. `bench/test_b05_matrix.py` runs the matrix and the workloads end to end against them and asserts the cells and languages that ran, the shuffle seed and positions, the smoke marking, that the offline step really is offline, that a failing cell and a failing toolchain turn the run red (`FAKE_FAIL`, `FAKE_FAIL_SHAPE`), and that nothing is left behind. The stand-ins prove the harness, never a result; real B05 numbers need real toolchains and a quiet host.

## B09 rehearsal

`B09_REHEARSAL=1` runs `bench/b09-harness.py` against a fake controller and worker (`bench/fake/b09/`: a `sentinel` shim for `fake-sentinel.py`, and stubs for `b09-git.py` and `seed-membership.py`) and a single `shim` script installed under the names of the privileged tools (`ip`, `tc`, `losetup`, `dmsetup`, `mount`, `umount`, `runuser`, `nsenter`, `chown`, `fallocate` and the others the harness calls). The shim logs every call to `FAKE_LOG` and keeps what the harness created in `FAKE_STATE`, so the harness's own cleanup finds real objects to remove and the tests assert that none remain. The harness refuses to start a rehearsal unless the shims answer, `B09_BENCH_HOME` and `FAKE_STATE` are set, and neither `--out` nor `--root` is inside `bench/`; it needs no root, listens on loopback ports from `B09_PORT_BASE`, caps its waits (`B09_TIMEOUT_CAP`) and skips the settle sleeps. Every rehearsal record carries `simulated: true` and `rehearsal: true`, and `bench/b09-gate.py` refuses such a record with exit 2: **a rehearsal is never evidence**. Knobs of the fake (`FAKE_DEFECT=lose-run-on-restart|never-reconnect`, `FAKE_429_EVERY`, `FAKE_SLOTS`, `FAKE_RUN_MS`, `FAKE_TIME_SCALE`) inject the defects the assertions must catch, and `bench/test_b09_rehearsal.py` checks that each one flips the named assertion. `disk-full-*` is recorded blocked in a rehearsal, because a shimmed mount is a plain directory and the filler would fill the real file system. The rehearsal also found a real harness defect: a call made while a restarted controller was still refusing connections raised instead of waiting for it; `call()` now retries refused or dropped connections for up to two minutes (capped by `B09_TIMEOUT_CAP`), but only in a rehearsal: a real run fails at once on a refused connection, so a crashed controller is never waited on inside a timed window such as the intake ack, and no POST is sent twice.

## Harness smoke

`bench/smoke.sh [--quick]` is the one entry point for the harness checks on a Linux verification host: every Python unit test under `bench/` (`--quick` leaves out the B05 matrix and B09 rehearsal tests, the slow ones), the Q13 fleet driver's self-test, and `micro-run.sh --smoke` for each contract whose binary is built. It prints PASS, `SKIP(pending)` (a busy host or a held lock), `SKIP(no binary)` or FAIL per item and a summary that counts the skips apart from the passes; only a FAIL turns it red. Contracts that compile a test binary (the ignored tests and M06) are included only with `SMOKE_COMPILE=1`. Nothing it writes is a measurement.

## Reproducing

1. Prepare rootless Podman for a non-root user per [Development](development.md#linux-executor-work) and pull the image by digest.
2. Build with `cargo release-linux` (or `cargo build --release -p sentinel-bench`) and copy `sentinel-bench` to a native-filesystem directory owned by that user.
3. As that user, run the direct baseline, then `podman system prune -f`, one `--warm-state cold --warmup 0 --samples 1` run, then warm runs with and without limits, all with `--output` to one file.
4. Commit the record under `bench/` and summarize it here with the host identity and any caveats.
