# Sentinel

Self-hosted CI engine in Rust, built so that a team's own machines beat hosted CI. One binary: `sentinel server` (the
controller: HTTP API, scheduler, SQLite store) and `sentinel worker` (runs jobs in rootless Podman or Firecracker) are
Linux-only roles; the CLI runs everywhere. `web/` is the interface (Next.js, a few Go route handlers).

## Priorities, in this order

1. **A wrong green is the worst bug this project can have.** Never trade correctness, durability or tenant isolation for anything.
2. **Speed is the product.** On hot paths (dispatch, worker link, logs, cache, store) avoid every allocation, copy, syscall, lock and database round trip the work does not need.
3. **Light and clean.** Little memory, no work at rest, small binaries, few dependencies, and interfaces that are small, consistent and hard to misuse. One implementation per concept; delete before adding; no option, trait or table for a future user.

Dependencies stay current across major versions, security first. Replace one when an alternative is faster, safer, lighter or has a clearly better API; measure what can be measured.

Everything has a bound: memory, queues, disk, rows, retries, time. One tenant, one bad row or one slow peer must never stop the others.

Until the first release tag, no stored or wire format needs compatibility: change the format and the baseline, not a migration path.

## Checking work

On the owner's Windows machine only `cargo fmt` and `pnpm -C web typecheck` tell the truth. `cargo lint` there skips
everything behind `cfg(target_os = "linux")`, which includes the whole worker. Builds and tests run on a Linux host:

```sh
scripts/verify/on-host.sh <name> 'cargo clippy --locked --workspace --all-targets --all-features -- -D warnings'
scripts/verify/on-host.sh <name> 'cargo nextest run --locked --all-features -p sentinel-store --test dispatch'
```

It ships uncommitted work, builds incrementally per `<name>`, and enforces the rules for those machines, which also run
production services. Do not ssh to them any other way, and never start, stop or change anything there. `-H reference` and
`-H arm64` pick the other hosts; `-x` takes the machine for a measurement.

- Run the tests that cover the change; the whole suite once at the end. Use nextest, never `cargo test`: `.config/nextest.toml` keeps timing-sensitive suites apart.
- Suites that need Podman or KVM are `#[ignore]`d. A default run says nothing about the executor. Ask for them: `SENTINEL_PODMAN_TESTS=1 cargo nextest run ... --run-ignored only`.
- A fix needs a test that failed before it, for the right reason.
- A test double proves nothing about the real service. GitHub's, Podman's and the registries' behaviour comes from their documentation or a recorded response; say which.
- Never write a number you did not measure, anywhere. Say it is unmeasured.

## Invariants

- The controller never executes repository code and never holds a handler permit, a database reader or a lock while it waits for a peer.
- One process owns the database, with one writer. No file or network work inside a write transaction.
- Every query for tenant data is scoped by tenant, in SQL.
- An attempt's state changes only under its fence, in one transaction with everything that follows from it.
- The worker treats every path a job could write as hostile: open through a held directory descriptor, without following links, bounded.
- Secrets, tokens and configuration contents never reach logs, errors, process arguments or URLs.

## Writing

- A comment gives a reason, an invariant or a trap. No history, dates, task or finding IDs, and nothing the code already says.
- Docs describe current behaviour for one named reader. Evidence and history belong in the pull request.
- Some docs are compiled into the MCP server or checked by tests: after editing `docs/`, run `scripts/check-doc-links.sh` and the tests that name the file.

## Git

- Branch from `main`, open a pull request, merge when CI is green. Leave no merged branch behind.
- Subjects start with `feat:`, `fix:`, `perf:`, `refactor:`, `build:`, `docs:` or `test:` and say what changes for a user or operator.
- No AI attribution or co-author trailers in commits; say it in the pull request.
- The repository is public. No real host names, addresses, account names or private repository names, and no exploitation steps for a fixed vulnerability.
