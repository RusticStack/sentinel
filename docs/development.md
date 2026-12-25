# Developing Sentinel

Run the commands below from the **repository root**. The shared shortcuts live in [`.cargo/config.toml`](../.cargo/config.toml); they use Cargo directly, with no additional task runner or scripting runtime.

## Prerequisites

### All contributors

- Git and rustup. The repository pins Rust 1.97.0 and requests rustfmt/Clippy in `rust-toolchain.toml`; rustup installs missing components when a Cargo command runs.
- A native linker/toolchain: Linux C toolchain and libc development files; Windows Visual Studio Build Tools with the C++ workload and matching Windows SDK.
- Network access for initial toolchain and locked dependency downloads. No GitHub App, cloud account, database service, Node/Deno process, or container engine is required for the Rust lifecycle tests.
- For the web interface only: Node 22.18+, pnpm, Go 1.25+ and Playwright's Chromium for its browser tests ([web interface](web-ui.md)).

See [Rust foundation](rust-foundation.md) for the architecture/target matrix. Use a Linux host or Linux VM for server/worker work. Windows builds the portable CLI; macOS is not supported ([supported platforms](../README.md)). WSL2's filesystem and container isolation do not qualify for executor benchmarks.

### Linux executor work

Prepare a dedicated Linux x86_64 or arm64 environment before running the executor, its tests or its benchmarks:

- Rootless Podman and its distribution-supported OCI runtime, with unprivileged user namespaces enabled.
- A non-root worker account with non-overlapping subordinate UID/GID ranges in `/etc/subuid` and `/etc/subgid`, and the `newuidmap`/`newgidmap` helpers.
- cgroup v2 with CPU/memory controller delegation to that account. Detecting v2 is not enough: check that limits are actually enforced.
- Supported rootless networking and overlay storage helpers for the installed Podman/kernel combination. Keep worker images, workspaces and caches on a local Linux filesystem; do not use a network home or Windows-mounted tree as the performance reference.
- Git, sufficient local disk capacity/inodes, and the standard `kill` executable used by lifecycle tests.

Use the distribution's maintained packages and the [Podman rootless documentation](https://docs.podman.io/en/latest/markdown/podman.1.html). As the intended worker account, inspect:

```sh
podman info --debug
podman unshare cat /proc/self/uid_map /proc/self/gid_map
```

The executor's own tests (`crates/sentinel-worker/tests/podman.rs`, `tests/end_to_end.rs`) run real containers and therefore only as such an account: build them as usual, then run the binaries with `SENTINEL_PODMAN_TESTS=1` from a login shell of the worker account (for example `sudo -iu benchmark env SENTINEL_PODMAN_TESTS=1 <target>/debug/deps/podman-<hash>`); without the variable they print `skipped` and pass nothing. The same holds for every other test file that reads the variable (`grep -rl SENTINEL_PODMAN_TESTS crates`) and for the executor's unit test `executor::tests::a_panicking_attempt_is_torn_down_and_reported` (run the lib's test binary with that filter). `tests/prefetch.rs` also needs the registry: it pulls `hello-world` and `python:3.12-slim` from Docker Hub by digest and removes only those two images, so it can share the account's store with the other suites. The checkout tests need only `git`. The live-controller support (`crates/sentinel-worker/tests/support/live.rs`) force-removes every container carrying its worker's label when it is dropped: a failing test can end while its attempts' threads still run and the process can exit before they tear their containers down, and no later worker start reconciles a test's one-off worker id, so without that cleanup failed runs leave containers behind.

On a KVM verification host the same job suites (`end_to_end`, `slice`, `k09`, `secret_isolation`) run under Firecracker microVMs when `SENTINEL_MICROVM_TESTS=1` is set together with `SENTINEL_FIRECRACKER`, `SENTINEL_GUEST_KERNEL` and `SENTINEL_GUEST_AGENT` (the account still needs rootless Podman, which pulls the image the guest root file system is built from); run each binary once per executor ([executor](executor.md#microvms)). Run them on the verification host as the worker account with `nice -n 19 ionice -c3` and a bounded `taskset` under `flock -o /tmp/sentinel-verify.lock` (`-o` keeps a leaked Firecracker from holding the lock), with `CARGO_TARGET_DIR` and `TMPDIR` on the host's scratch and `XDG_RUNTIME_DIR`/`DBUS_SESSION_BUS_ADDRESS` of the account's user session set (`systemd-run --user` scopes need them); build the agent with `cargo build --release -p sentinel-agent --target x86_64-unknown-linux-musl` and point `SENTINEL_GUEST_AGENT` at it.

The log path's crash-consistency checks (`tests/crash_consistency.rs`, [logs](logs.md#bounds)) are opt-in too. `SENTINEL_CRASH_TESTS=1` runs the POSIX-strict crash model; it needs `strace` and nothing else (about a minute in a debug build, with scratch in `/dev/shm`). `SENTINEL_POWER_LOSS_TESTS=1` runs the power cuts on ext4 and XFS; it needs root, the `dm-flakey` target (`modprobe dm-flakey`), `losetup`, `dmsetup`, `mkfs.ext4` and `mkfs.xfs`, and takes a few minutes: `sudo env SENTINEL_POWER_LOSS_TESTS=1 cargo test -p sentinel-worker --test crash_consistency -- power_cut_on_dm_flakey --nocapture`.

The benchmark runner records runtime/kernel/filesystem/cgroup details automatically; see [Benchmarking](benchmarking.md) for the baseline. Podman is a worker execution prerequisite, not a dependency for the controller lifecycle or portable CLI.

## Daily checks

The `test-*` commands below run on the verification hosts ([Where tests run](#where-tests-run)); `fmt-check`, `lint` and `release-*` are the local ones. On Linux and Windows:

```sh
cargo fmt-check
cargo lint
cargo test-cli
cargo release-cli
```

To apply formatting, run `cargo fmt --all`, then repeat `cargo fmt-check`. All compiling aliases use `--locked`; intentional dependency changes must update and commit `Cargo.lock`.

For Linux role changes, also run:

```sh
cargo lint-linux
cargo test-server
cargo test-worker
cargo test-linux
cargo release-linux
```

`cargo run -p sentinel -- pipeline validate <file>` and `pipeline explain <file> [--json]` check a `.sentinel.yml` offline on any platform (see [pipeline schema](pipeline-schema.md#bindings-and-offline-validation)). `cargo bench-noop --help` runs the benchmark runner in release mode; see [Benchmarking](benchmarking.md). `cargo probe --help` runs the feasibility probes; see [feasibility probes](feasibility-probes.md).

For the AI process (`ai/`) — Effect 4 with exact pins, so a dependency change is a code change:

```sh
pnpm install
pnpm -C ai typecheck
pnpm -C ai test:unit
```

Its tests contact no provider: the provider paths run against a recording fake HTTP client (the
fake is the only client in the context, so every request the process made is one the fake saw),
and the controller side runs over the API in `crates/sentinel-api/tests/ai_requests.rs`. Both
packages are members of the repository's pnpm workspace, so one `pnpm install` at the root resolves
both and `pnpm typecheck` checks both.

After renaming a heading or moving a file under `docs/`, run `scripts/check-doc-links.sh` (no build needed): it fails on any Markdown link to a missing file or heading anchor in `README.md`, `CLAUDE.md`, `plan.md`, `TODO.md` and `docs/*.md`. Name headings for what they describe, not for the tracker item that introduced them; anchors are public.

The role tests cover each feature independently and together, including unavailable-role errors in single-role builds. `test-cli` runs with default features, which currently exclude both roles. `--all-targets` in the lint aliases checks package tests/examples as well as the binary; it does not cross-compile for every operating system. Cross-target checks are documented in [Rust foundation](rust-foundation.md).

For web interface changes (`web/`):

```sh
pnpm -C web install --frozen-lockfile
pnpm -C web typecheck
pnpm -C web test:unit
go -C web test ./internal/...
pnpm -C web build
pnpm -C web exec playwright install chromium-headless-shell
pnpm -C web test:browser
pnpm -C web budget
cargo test -p sentinel-api --test web_browser -- --ignored --nocapture the_web_interface
cargo test -p sentinel-github --features fake --test fake_web
```

The last command starts a seeded real controller and the built interface; `serve_the_fixture` (same test binary) serves them for a person to look at (`SENTINEL_SERVE_SECS`, default 600), and `node web/test/serve.ts` does the same with a fake controller. For live editing, run `pnpm -C web dev` with `SENTINEL_API` pointing at a controller: the development server forwards the controller's paths, as the reverse proxy does in a deployment. Sign in on the origin the controller names as `public_url`, whose session cookie the development server shares (cookies ignore the port).

Each command returns Cargo's exit status. Stop and fix failures before proceeding. There is no aggregate alias hiding intermediate failures. Extra test arguments can be appended, for example `cargo test-linux -- --nocapture`.

Release output is `target/release/sentinel` (`sentinel.exe` on Windows). CLI and role builds have the same binary name: the most recent build for that profile/target determines the available roles. `release-linux` produces the combined Linux distribution. Setting `CARGO_TARGET_DIR` changes output locations normally. The distributable packages (server, worker, CLI, the static guest agent and the Windows CLI, with `SHA256SUMS` and a digest manifest) are built and verified by `scripts/release/package.sh` and `package.ps1` ([releasing](releasing.md)), the third-party inventory is checked by `cargo licenses` and `scripts/release/check-inventory.sh`, and the server unit by `scripts/release/check-server-unit.sh` ([deployment](deployment.md)).

## What CI proves

`.github/workflows/ci.yml` runs on every pull request and on every push to a branch that is not `main`,
on `ubuntu-latest`: `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D
warnings`, the workspace test suite with cargo-nextest, and the Linux roles' all-feature lint, all-feature
suite, release build and a start of the built binary, and the [dependency gate](releasing.md#dependency-and-license-inventory)
(`scripts/release/check-inventory.sh` and `cargo deny check advisories`). The cargo registry and target directory are cached
per job and every cargo command is `--locked`; the toolchain is `rust-toolchain.toml`'s, which rustup
installs on the first call. There is no Windows leg: the crate cross-compiles for
`x86_64-pc-windows-msvc`, but no Windows host runs it yet ([backlog](backlog.md) N01), so a leg here would
be red by default and prove nothing.

**CI is a smoke, not the gate.** [Where tests run](../CLAUDE.md#where-tests-run) makes `kvm-host` and
`reference-host` authoritative, and four tests depend on the host rather than on the tree, so both CI
suites exclude them by name (`-E "not test(…) and …"` in the workflow):

| Test | Why it needs a host |
|---|---|
| `sentinel-worker` `attempt::secret_provisioning::a_canary_binds_runs_redacts_and_is_cleaned_up_without_a_sandbox` | scans a staged secret tree for a canary; the file contents after the wrapper runs differ on a GitHub runner from a verification host (fails there, passes here) |
| `sentinel-api` `history::the_history_routes_answer_within_200_ms_p95_on_ten_thousand_runs` | a latency budget; a shared two-core runner beside three thousand other tests cannot meet 200 ms p95, and the number would be a claim about the runner, not the code |
| `sentinel-api` `storage_drills::an_override_changes_what_the_next_check_enforces_and_the_next_pass_removes_without_a_restart` | waits for a maintenance tick inside a wall-clock window |
| `sentinel-api` `storage_drills::a_tenant_at_its_hard_threshold_stops_admitting_work_and_the_reason_is_where_an_operator_reads_it` | the same maintenance-tick window |

Every one of them passes in this repository's own container and is part of `cargo test-linux` on the
verification hosts; the list is here so a green CI never stands in for that run, and so a failure that
joins the list is a decision with a reason rather than a quiet skip.

Both suites run with `--retries 2`. Several tests are timing-sensitive by design — a TOTP window, a
maintenance tick, a lease deadline — and a two-core runner beside three thousand concurrent tests moves
those windows in ways a verification host does not. A retry that passes is still reported as retried in
nextest's summary, so a test that needs the retry repeatedly shows up as a flake to fix rather than
silently succeeding; nothing here weakens an assertion.

## Local two-process workflow

Open two Linux terminals at the repository root. Use separate writable directories, with no elevated privileges:

```sh
cargo dev-server --data-dir "$PWD/data/controller" --check
cargo dev-worker --data-dir "$PWD/data/worker" --check
```

These validate configuration without creating state. Then, in terminal one:

```sh
cargo dev-server --data-dir "$PWD/data/controller"
```

In terminal two:

```sh
cargo dev-worker --data-dir "$PWD/data/worker"
```

The aliases already contain Cargo's `--` separator; append Sentinel arguments directly. Each alias selects its own role feature explicitly. Initial builds may briefly wait on Cargo's build lock; the running process does not retain that lock. Configuration and startup output identify the role and resolved path.

The server answers the API and the worker link; a worker connects only when its configuration names a controller ([configuration](configuration.md#run-the-processes)). Stop each with Ctrl+C; it reports shutdown and exits successfully. Existing directory contents remain. `SIGTERM` and `SIGHUP` also request shutdown; SIGHUP does not reload configuration.

For file-based configuration, copy the appropriate [server](../examples/server.toml) or [worker](../examples/worker.toml) example into `.local/` and supply `--config .local/server.toml` or `--config .local/worker.toml`. Create `.local/` first and set an absolute writable `data_dir`, or override it on the command line. See [configuration](configuration.md) for precedence, size limits, and exit codes.

### Operator first run

A fresh controller has no administrator. Pick one way to create the first:

1. **Web wizard (no shell for the person doing it).** Start the controller (`cargo dev-server --data-dir "$PWD/data/controller"`). Its console prints one `setup_required` line with a token, and the same token is in `data/controller/setup-token` (mode `0600`). Open the web interface, which shows the wizard while setup is open, paste the token, and choose the administrator's address and password, the registration policy (`invite-only` is the default; `approval-required` lets anyone apply; `closed` admits nobody new), whether approved users may create organizations, the instance name and base URL, optionally a first organization, and optionally send a test message through the configured Resend sender (a failed test blocks nothing). The token lives an hour and a restart issues a new one; five wrong guesses lock setup for five minutes. To try email delivery on a development host, put a Resend API key in an owner-only file and start the controller with `SENTINEL_RESEND_API_KEY_FILE=<file> SENTINEL_EMAIL_FROM='Sentinel <you@your-verified-domain>'` (plus `public_url` and a master key); without them the host-local `sentinel admin` commands print the links. Tests never reach Resend: `sentinel-mail`'s `test-endpoint` feature, enabled only by dev-dependencies, points the client at a local scripted server.
2. **CLI.** `printf '%s' "$PASSWORD" | sentinel admin bootstrap --data-dir … --username root`. It closes the same latch and invalidates any open wizard token.

Either way the administrator can then enroll a second factor from the account page, invite people by address, and (under `approved-users`) let approved accounts create their own organizations. [Admission](admission.md#first-run-setup) describes the guarantees; [configuration](configuration.md#first-run-setup-without-a-shell) the files and log line.

### Where tests run

Maintainers run test suites, browser tests and benchmarks on designated Linux verification hosts rather than a workstation or WSL. Local checks are limited to formatting, `cargo check`/lint and `pnpm -C web typecheck`. Host addresses, accounts and keys belong in git-ignored local configuration; [`.env.example`](../.env.example) documents the variable names without providing credentials.

| Host class | Role |
|---|---|
| x86_64 with KVM | Default verification, multi-host controller and microVM tests |
| x86_64 without nested KVM | Same-hardware reference benchmarks and rootless-Podman workers |
| arm64 without nested KVM | arm64 rootless-Podman worker tests |

Use an unprivileged test account with subuid/subgid allocation, systemd user lingering and the permissions required by the test role. KVM tests also need access to `/dev/kvm`. Install the pinned Rust toolchain, `cargo-nextest`, a C toolchain, `pkg-config` and `uidmap`; [`bench/hosts/align-toolchain.sh`](../bench/hosts/align-toolchain.sh) and [`bench/hosts/build-podman.sh`](../bench/hosts/build-podman.sh) describe the aligned container, Node and pnpm toolchain. Browser tests additionally need Chrome for Testing's `chrome-headless-shell`; set `SENTINEL_BROWSER` to its executable or wrapper. There is no Linux arm64 Chrome for Testing build, so browser tests require an x86_64 host.

Run from a disposable checkout on the verification host. Do not use a production checkout or alter production data and services. On a shared host, run under `nice -n 19 ionice -c3`, limit `CARGO_BUILD_JOBS`, check `/proc/pressure/cpu` first and postpone the run when the host is busy. Fault injection must stay inside Sentinel's own processes, network namespaces and loop devices. Stop test processes by PID, never by a command-line pattern.

Benchmarks run only on the host class pinned by their contract. Set `SENTINEL_BENCH_HOST_LABEL` and, when an account label is needed, `SENTINEL_BENCH_USER_LABEL` to stable anonymized values for public records; the harnesses do not capture machine or account names. Record load and CPU pressure with every sample, and never combine measurements from different hosts into one series. A contended host is not a baseline.

The `test-*` aliases use cargo-nextest with `--no-fail-fast`, running every test of every binary in parallel and in separate processes. The workspace has no doctests. `tests/browser.rs` supplies its own libtest-compatible entry point for nextest discovery and filtering. The `sentinel-link` fleet binaries are the exception: they drive real controller and worker sessions and several of them assert on placement order and throughput, which a shared CPU distorts, so `.config/nextest.toml` runs `fleet` and `fleet_sessions` one test at a time.

`bench/q10-fleet-stress.sh` repeats just those two binaries and records every run, with the assertion of every test that failed, to `bench/q10-fleet-stress.jsonl`: `SENTINEL_SRC=/checkout SENTINEL_BENCH_HOST_LABEL=<label> SPIN=2 ITER=20 bench/q10-fleet-stress.sh` runs twenty of them beside two busy loops, which deschedules the session threads the way a machine running another suite does, and stamps the build and host of each run. A change to placement, admission or the wake path is stress-run this way before it is called fixed; a clean run under that load is the evidence, not a clean run on an idle host.

`bench/smoke.sh [--quick]` runs the benchmark harnesses once at tiny parameters (every Python unit test under `bench/`, the Q13 self-test, and `bench/micro-run.sh --smoke` for each contract whose binary is built) and counts passes, pending runs and missing binaries apart; it belongs on the Linux verification host, like every other test ([benchmarking](benchmarking.md#harness-smoke)).

The Wave 1 verification gate is scripted: [`scripts/verify/wave1.sh`](../scripts/verify/wave1.sh) runs each host's share of it under these rules and leaves a record ([the Wave 1 gate](wave1-gate.md)).

## Panicking calls in production code

`clippy::unwrap_used` and `clippy::expect_used` are **not** enabled in `[workspace.lints]`: a lint at `warn` fails `cargo lint` (which denies warnings) until every call outside test code is converted, and many are deliberate invariants (a fixed-size slice conversion, a `Mutex` poison, a value checked a line earlier) whose rewrite into error paths would add branches to hot paths for cases that cannot happen. Blanket `#[allow]`s would hide the real decisions. When touching a file, convert a site whose failure is reachable from input; justify each remaining one with `#[expect(clippy::expect_used, reason = "...")]`. List the sites with a search for `.unwrap(` and `.expect(` outside test modules.

## Generated data and credentials

The repository ignores:

| Location | Purpose |
|---|---|
| `target/` | Build output |
| `data/` | Development controller and worker state |
| `.local/` | Local configuration, captures and temporary developer files |
| `.env`, `.env.*` | Local environment files; `.env.example` remains shareable |
| `.cargo/credentials`, `.cargo/credentials.toml` | Accidental repository-local Cargo credential files |
| `*.sqlite`, `*.sqlite-wal`, `*.sqlite-shm` | Runtime metadata and sidecars |

Sentinel does not load dotenv files. Keep actual credentials in an OS credential store or protected files outside the checkout; `.local/` is ignored, not encrypted. Current TOML examples contain only paths. Commit sanitized examples and the lockfile, not generated state or tokens. Use `git status --short` and `git diff --cached --check` before committing; review the staged content as well.

Command verification is recorded in [TODO.md](../TODO.md). See [runtime foundations](runtime-foundation.md) for tracing, IDs, the timing contract and bounded work lanes, [Benchmarking](benchmarking.md) for the no-op runner and its baseline, and the [CI baseline](ci-baseline.md) and [feasibility probes](feasibility-probes.md) for the measured reference.
