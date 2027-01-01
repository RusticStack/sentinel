# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Sentinel is a self-hosted CI engine in Rust. Its selling point is speed on machines the user owns. When this file or a page in `docs/` disagrees with the code, follow the code and correct the text in the same change.

## What decides

1. **Never report green for something that was not green.** Correctness, durability and tenant isolation are not traded for anything.
2. **Speed is the product.** Dispatch, the worker link, logs, caches and the store are hot paths: no allocation, copy, syscall, lock or round trip the work does not need. Back a performance claim with a measurement (`bench/`, `docs/performance.md`), and call anything unmeasured unmeasured.
3. **Light and clean.** Little memory, no work at rest, few dependencies, one implementation per concept. The toolchain and every dependency stay on their newest release, major versions included, and the code uses what those releases add (`crates/CLAUDE.md`). Replace a dependency when another is faster, safer, lighter or has a clearly better API.

There is no release yet, but there are installations whose data has to stay, so what is stored or sent changes by the rules in `docs/compatibility.md`: a migration is appended, a decoder keeps the old version. What only people and scripts see (commands, configuration, pages, the HTTP API) may still change for the better without a way back.

## Checking work

```sh
scripts/verify/on-host.sh NAME 'cargo lint-linux'
scripts/verify/on-host.sh NAME 'cargo nextest run --locked --all-features -p sentinel-store --test dispatch part_of_a_test_name'
scripts/verify/on-host.sh -p NAME 'cargo test-linux'  # the whole suite: once, at the end
cargo lint-windows  # the agent of Windows machines, which nothing above compiles
```

`on-host.sh` runs the command on a Linux verification host against this checkout, uncommitted changes included, and returns its output and exit code. Each NAME keeps its own incremental build, takes from a shared cache what another has compiled, and runs one command at a time. `-p` builds without that cache: the suite before a merge runs this way. `-k NAME` ends the command that is running or waiting, and `-d NAME` removes what the name left on the host once its work is merged. It runs on the `reference` host; `-H kvm` is only for what needs KVM and `-H arm64` for arm64. `-x` waits for the machine to itself for a measurement. Those hosts also run production services: this script is the only way to use them, and nothing on them is to be started, stopped or changed outside it. On a Linux machine the quoted commands also run directly.

- A green build elsewhere proves little: off Linux most of the worker is compiled out, and without `--all-features` only the portable CLI is built.
- `cargo lint-windows` runs on any machine after `rustup target add x86_64-pc-windows-msvc`. Run it when you change `sentinel-agent` or the messages it speaks. Its tests run on Windows: `cargo nextest run --locked -p sentinel-agent`. The job `windows` of `.sentinel.yml` runs them and those of the portable CLI.
- Tests that need Podman, KVM or a browser are `#[ignore]`d, so a green suite says nothing about running jobs. `crates/sentinel-worker/CLAUDE.md` says how to run the first two, `docs/development.md` the browser ones.
- Use nextest, not `cargo test`: `.config/nextest.toml` keeps the timing-sensitive suites apart.
- Web: `pnpm -C web typecheck` and `test:unit` run anywhere; `build`, `test:browser` and `budget` belong in `on-host.sh`.
- After changing dependencies run `scripts/release/check-inventory.sh --write` (needs cargo-deny and cargo-about). After editing `docs/` run `scripts/check-doc-links.sh`; `pipeline-schema.md`, `recipes.md` and `hash-files.md` are also compiled into the MCP server.

## How a job travels

- `sentinel-intake` records a webhook, poll or schedule before it does any work, then reads and compiles the pipeline at that exact commit. `sentinel-store` turns it into a run, its jobs and an immutable run spec.
- The dispatcher in `sentinel-link` places jobs with `store::dispatch` and offers them over a connection the worker opened. An offer carries a lease and a fence. Every message that changes the attempt's state names the fence, and a stale one changes nothing. Logs and artifacts name the attempt and are checked against the worker that holds it.
- `sentinel-worker` runs the attempt and reports it. The controller applies each report in one transaction, with everything that follows from it: dependent jobs, concurrency locks, GitHub checks, outcomes.
- Commits wake whoever waits. Event streams, long polls and the GitHub outbox in `sentinel-checks` listen to `Store::changes`, log followers also to the log store's own; do not add polling beside them.

Something a job can newly declare or report crosses all of these: `sentinel-pipeline` (schema, compiler, run spec), `sentinel-protocol` (attempt summary), `sentinel-link` (message), `sentinel-store`, `sentinel-api`, then `web/src/api`. A field that stops halfway is a bug nobody sees.

## Rules the code depends on

- The controller never runs repository code. While it waits for a peer it holds no handler permit, database reader or lock.
- Queues, rows, retries, memory, disk and time all have a bound. One tenant, one bad row or one slow peer must not stop the others.
- Text from a repository or a job is hostile, and so is every path a job could write.
- Secrets, tokens and configuration contents stay out of logs, errors, process arguments and URLs.
- Durations and deadlines use the steady clock (`UnixMillis::steady`). Wall-clock time is for display, schedules, retention and credential expiry. A value that was not measured is absent, never zero.

## Working here

- The fakes for GitHub, registries and Podman encode our own assumptions, and bugs have hidden behind that. Take their behaviour from the real documentation or a recorded response, and say which in the test.
- A fix comes with a test that failed before it.
- Comments state a reason, an invariant or a trap. Leave out history, dates, task numbers and what the code already says.
- Docs describe present behaviour for one kind of reader. Evidence and history go into the pull request.
- Commit subjects start with `feat:`, `fix:`, `perf:`, `refactor:`, `build:`, `docs:` or `test:` and say what changes for a user or operator. Commits carry no AI attribution; the pull request says it instead.
- Until the first release, merge once the suite has passed on a verification host, without waiting for CI. A red `main` comes before new work. Delete the branch after merging.
- The repository is public: no real host names, addresses, account names or private repository names, and no steps to exploit something just fixed.
