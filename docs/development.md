# Development

For people who change Sentinel. [Architecture](architecture.md) explains the parts, `CLAUDE.md` and the files beside the code hold the rules, for people as much as for agents.

## Set up

- Git and rustup. `rust-toolchain.toml` pins the compiler, and rustup installs it on the first Cargo command.
- A C toolchain. On Windows: the Visual Studio Build Tools with the C++ workload and a Windows SDK.
- `cargo-nextest` for tests.
- For the web interface: Node 22.18 or newer, pnpm (its version is in `web/package.json`) and Go 1.27 or newer.

The controller and the worker run on Linux only, x86_64 or arm64. The CLI also builds on Windows. macOS is not supported, and WSL is not a place to test the worker.

A worker needs rootless Podman on cgroup v2, an account of its own with ranges in `/etc/subuid` and `/etc/subgid`, and a local file system. `sentinel worker --check --config FILE` says what a machine lacks.

## Build and check

Aliases are in [`.cargo/config.toml`](../.cargo/config.toml).

| Command | Checks |
|---|---|
| `cargo fmt-check` | formatting |
| `cargo lint` | the portable CLI, on Linux and Windows |
| `cargo lint-linux` | everything, with both roles |
| `cargo test-linux` | the whole suite with both roles |
| `cargo test-server`, `cargo test-worker`, `cargo test-cli` | one role, or none |
| `cargo licenses`, `cargo advisories` | the policy for dependencies, and known vulnerabilities |
| `scripts/check-doc-links.sh` | links in the documentation, also to headings; on Linux, as it takes minutes on Windows |
| `python3 -m unittest discover -s bench -p 'test_*.py'` | the benchmark scripts and their records |

A green `cargo lint` on Windows says nothing about the server or the worker: most of their code is not compiled there.

The binary of every build is `target/release/sentinel` or `target/debug/sentinel`. Which roles it has depends on the last build, and a role it was built without ends with an error that says so.

## Run it

```sh
cargo dev-server --config .local/server.toml
cargo dev-worker --config .local/worker.toml
```

Start from [`examples/server.toml`](../examples/server.toml) and give both a data directory under `data/`, which Git ignores, as it does `.local/`. With `--check` they only check their configuration. Without a `public_url` a worker can enroll over plain HTTP on the loopback address:

```sh
sentinel worker enroll --controller-url http://127.0.0.1:7080 --name local --config .local/worker.toml --data-dir "$PWD/data/worker" < secret-file
```

[Onboarding](onboarding.md) has the steps in between. [`scripts/release/check-local-mode.sh`](../scripts/release/check-local-mode.sh) is the shortest complete example: controller, worker and Git remote on one machine, up to a finished job.

For the web interface, `pnpm -C web dev` with `SENTINEL_API` set to a controller's address. To look at it with data in it and no set-up:

```sh
node web/test/serve.ts                # with a fake controller
cargo test --all-features -p sentinel-api --test web_browser -- --ignored --nocapture serve_the_fixture   # with a real one; needs pnpm -C web build
```

## Where tests run

Maintainers run tests on Linux verification hosts, not on their own machines:

```sh
scripts/verify/on-host.sh NAME 'cargo nextest run --locked --all-features -p sentinel-store --test dispatch'
```

The script ships the working tree, uncommitted changes included, and runs the command as an unprivileged account at idle priority. `NAME` keeps its own incremental build and takes what another name has compiled from a cache on the host ([mbx](https://mr-boxington.jdx.dev)), which has a fixed size. `-p` builds without the cache, for the suite before a merge; `-d NAME` removes what a name left behind. `-H` picks the host: `reference` without it, `kvm` only for what needs KVM. `-x` waits for it alone, for measurements. All runs of a host together have a bound: two thirds of its processors, and a part of its memory, which the script names for each host. `kvm` takes one run at a time and `reference` two. The containers and microVMs of tests have bounds of their own beside that; on `reference` and `arm64` they are small, so a test that needs more than one or two GiB in a container belongs on `kvm`. Development builds have no debug information unless the command sets `CARGO_PROFILE_DEV_DEBUG`, which keeps writes few.

On the servers a command sees a file system of its own as `/var/tmp` and as its home, and the rest of the machine is read-only to it. The script makes that file system in `/var/lib/sentinel-verify.img`, a file of a fixed size, and mounts it again after a restart. Its loop device has a limit on writes. The machine's own disk must never have one, because there a limit holds up every database of the machine. When the file system is full, remove names with `-d`. The home starts as a copy of the account's; [`align-toolchain.sh`](../bench/hosts/align-toolchain.sh) has it copied again.

Beside every run on a server a watcher measures how long an `fsync` on the machine's own disk takes, while the run writes. If 1 in 100 takes longer than 50 ms within ten seconds in which the tests wrote more than 20 MB and more than everything else on the machine, it ends the run with exit code 143 and a line that says so. Start it again later, or let it write less. A run that goes on says at its end how long an `fsync` took at worst and who wrote at the time.

The addresses are in `.env`, which Git ignores; [`.env.example`](../.env.example) lists the names. The hosts also run production services, so nothing on them is touched any other way.

| `-H` | Host |
|---|---|
| `kvm` | x86_64 with KVM: everything, microVMs included |
| `reference` (default) | x86_64 without KVM |
| `arm64` | arm64 without KVM |
| `local` | A machine of your own, over SSH or a WSL 2 distribution with systemd on Windows. In WSL nothing starts while the drive of the distribution or of `TEMP` has less than 15 GB free |

[`bench/hosts/align-toolchain.sh`](../bench/hosts/align-toolchain.sh) prepares a host.

### Tests that need more than a toolchain

They are `#[ignore]`d with the reason, so a normal run reports them as skipped. Ask for them with `--run-ignored only` where their needs are met; then a missing one is a failure, not a skip.

| Tests | Need |
|---|---|
| jobs in containers and microVMs (`sentinel-worker`) | [`crates/sentinel-worker/CLAUDE.md`](../crates/sentinel-worker/CLAUDE.md) has the commands |
| `-p sentinel --test worker_install` | rootless Podman, `SENTINEL_PODMAN_TESTS=1`: the installer in a throw-away machine |
| `-p sentinel-link --test netns` | unprivileged user namespaces and `ip`: broken networks |
| `-p sentinel-worker --test crash_consistency` | `strace` and `SENTINEL_CRASH_TESTS=1`: a crash at every point of a log's life |
| the same, `power_cut_on_dm_flakey` | root, `dm-flakey` and `SENTINEL_POWER_LOSS_TESTS=1`: real power cuts, on a machine of your own |
| `-p sentinel-api --test history --test archive` | a host to itself (`-x`): latency budgets |
| `scripts/verify/install-proof.py` | `/dev/kvm` and rootless Podman: the installers on [fresh virtual machines](releasing.md#on-fresh-machines) |
| `scripts/git-fixtures/run.sh exercise` | rootless Podman: hooks of real [Git forges](../scripts/git-fixtures/README.md) |
| browser tests | below |

The web interface's own tests:

```sh
pnpm -C web install --frozen-lockfile
pnpm -C web typecheck && pnpm -C web test:unit && go -C web test ./internal/...
scripts/verify/on-host.sh NAME '
  pnpm -C web install --frozen-lockfile && pnpm -C web build && pnpm -C web budget
  pnpm -C web exec playwright install chromium-headless-shell
  pnpm -C web test:browser
  cargo test --locked --all-features -p sentinel-api --test web_browser -- --ignored the_web_interface'
```

The fake controller only confirms what its authors believe. Before a release, and after a change of the API or of the pages that follow a run, drive a whole deployment as well: a new controller is set up in the browser, a worker with rootless Podman joins, and jobs that pass, fail, are canceled, find no worker or name an image or a secret that is not there come from pushes to a Git server over SSH. A second organization stands beside the first, and hears nothing of it. It needs the built interface, rootless Podman, `git`, `curl` and `sshd`, and removes everything it made. `KEEP=1` leaves it running at the end, to look around.

```sh
scripts/verify/on-host.sh NAME '
  pnpm -C web install --frozen-lockfile && pnpm -C web build
  cargo build --locked --all-features -p sentinel
  cargo build --release --locked -p sentinel-agent --target "$(uname -m)-unknown-linux-musl"
  SENTINEL_AGENT=$PWD/target/$(uname -m)-unknown-linux-musl/release/sentinel-agent node web/test/deployment.ts target/debug/sentinel'
```

After a change of the way from an empty controller to the first run, walk it. GitHub's pages are played by the fake, under GitHub's own name; `PICTURES` and `TEXTS` say what every page on the way shows:

```sh
scripts/verify/on-host.sh NAME '
  pnpm -C web install --frozen-lockfile && pnpm -C web build
  TEXTS=1 cargo test --locked --all-features -p sentinel-api --test first_hour -- --ignored --nocapture'
```

That one has no worker and no checks. The same way on a deployment as it is in use, with the binary itself, HTTPS under a public name, a worker that runs the job, the check on the commit, and the people who come in after the owner, needs what `deployment.ts` needs, and `openssl`:

```sh
scripts/verify/on-host.sh NAME '
  pnpm -C web install --frozen-lockfile && pnpm -C web build
  cargo build --release --locked -p sentinel-agent --target "$(uname -m)-unknown-linux-musl"
  SENTINEL_AGENT=$PWD/target/$(uname -m)-unknown-linux-musl/release/sentinel-agent TEXTS=1 cargo test --locked --all-features -p sentinel --test first_green -- --ignored --nocapture'
```

After a change of what members see, walk through one deployment with three organizations that must not notice each other, with shared machines and an App for each. It is started like `deployment.ts`, as `web/test/three-worlds.ts`; `TEXTS=DIRECTORY` keeps what every page said to each person.

There is no Chromium for Linux on arm64 that they could use.

How somebody new comes in, with a mailbox in the place of the mail service: invited by address, an account, the confirmed address, a second factor, and then only what they were given (`web/test/newcomer.ts`):

```sh
scripts/verify/on-host.sh NAME '
  pnpm -C web install --frozen-lockfile && pnpm -C web build
  cargo test --locked --all-features -p sentinel-api --test web_browser -- --ignored --nocapture somebody_new'
```

How soon a page shows its first run, or the first line of a log, with 300 repositories and 30,000 runs behind it (`SENTINEL_SPEED_REPOS`, `SENTINEL_SPEED_RUNS`), in the built interface and a release build of the controller. It also times the reads behind the pages, and then walks through what somebody with that many repositories does, `web/test/many.ts`:

```sh
scripts/verify/on-host.sh -x NAME '
  pnpm -C web install --frozen-lockfile && pnpm -C web build
  cargo test --release --locked --all-features -p sentinel-api --test web_browser -- --ignored --nocapture how_soon'
```

`web/test/fixtures/answers.json` has an example of what the controller answers to each read of the interface. A Rust test keeps it current, and the unit tests hold the types in `web/src/api` and the fake controller to it. After a change to an answer, on a Linux machine:

```sh
SENTINEL_WRITE_ANSWERS=1 cargo nextest run --locked --all-features -p sentinel-api --test overview web_interface_is
```

Only examples whose fields changed are written anew. A new read needs a line in `crates/sentinel-api/tests/support/web_answers.rs`.

## What CI proves

[`ci.yml`](../.github/workflows/ci.yml) runs on pull requests and again on `main`:

| Job | Runs |
|---|---|
| `checks` | formatting, both lints, licences and the third-party list, documentation links, shell scripts, the release manifest's verifier, the benchmark scripts, advisories |
| `Linux tests` | the whole suite once, then the release build and a start of the binary |
| `Node` | types, unit tests, build and size budget of the web interface, and its Go tests |

It does not replace the hosts: whatever needs Podman, KVM, a browser or root is skipped there. Nothing is retried, so a test that depends on timing fails. Two more workflows check advisories every day and rebuild the image for [runner mode](runner-mode.md) every week.

Actions are pinned by commit, tools by version, and every Cargo command uses `--locked`.

## Habits

- After changing dependencies, run `scripts/release/check-inventory.sh --write` and commit the result ([releasing](releasing.md#dependency-and-license-inventory)).
- Renaming a heading in `docs/` breaks links from code and scripts, which the link check does not see. Search for the old name.
- `.unwrap()` and `.expect()` are for what cannot happen. Where input can reach one, return an error.
- Do not set `target-cpu` or a build target in the repository: packages have to run on other machines than the one that built them.
- Measure with the scripts in `bench/` and commit the record; [performance](performance.md) says how.
