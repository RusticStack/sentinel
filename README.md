# Sentinel

Sentinel is a self-hosted CI engine built for speed on machines you own. One controller takes in pushes and pull requests, schedules jobs, and keeps logs and artifacts in SQLite and on local disk. Workers run each job in a fresh rootless container or a Firecracker microVM. Pipelines live in the repository as `.sentinel.yml`.

It needs no database server, message broker or hosted account. It works with GitHub (App, pull requests, checks) and with any Git server reachable over HTTPS or SSH.

> **Status: pre-release.** There is no tagged version yet. Commands, configuration and the HTTP API can still change without a way back; stored data is [carried along](docs/compatibility.md) by upgrades. Do not run it for work you cannot afford to lose.

## What it does

| | |
|---|---|
| **Pipelines** | Job graphs, conditions, matrices, typed inputs, schedules, caches, artifacts, secrets, concurrency groups |
| **Triggers** | Pushes, tags, pull requests, merge queues and deleted branches, from GitHub webhooks, or without pull requests and merge queues from a `post-receive` hook or polling; schedules; manual runs |
| **Execution** | Rootless Podman on Linux x86_64 and arm64, or a microVM per job on x86_64 hosts with KVM, there also with [Windows](docs/windows-jobs.md). A job has no network unless the worker's operator allows it |
| **Workers** | Added with one pasted command. They dial out to the controller, so they work behind NAT without a VPN or an open port |
| **Interfaces** | Web, CLI, HTTP API with live event streams, an MCP server for coding agents, GitHub checks |
| **Accounts** | Organizations, invitations, second factors, GitHub sign-in, scoped tokens |

Built, but not proven outside its tests: the installers anywhere but in x86_64 virtual machines, and [running GitHub Actions jobs](docs/runner-mode.md) of private repositories on Sentinel workers.

Not available: jobs on macOS, runs for pull requests from forks, more than one active controller. [Ideas](docs/ideas.md) says what most of them would take, and [Security](SECURITY.md) what is protected and what is not.

## How fast it is

[Performance](docs/performance.md) lists every measured number, how to repeat it, and the four gates the first release has to pass. Two of the four have no result yet: the comparison with a GitHub runner on the same machine, and the time from a fresh machine to the first run.

## A pipeline

```yaml
schema: 1
on: [push, pull_request]

jobs:
  test:
    image: docker.io/library/rust@sha256:<digest>
    resources: { cpu: 2, memory: 2GiB }
    timeout: 10m
    steps:
      - id: test
        run: cargo test --locked
```

A job has no network by default, so this one needs its crates in the repository or a worker that [allows network](docs/jobs.md#network). The [pipeline reference](docs/pipeline-schema.md) covers the rest, and [recipes](docs/recipes.md) has caches for common languages. The CLI checks a file without a server, on Linux and Windows:

```sh
cargo run -p sentinel -- pipeline validate fixtures/pipelines/valid/minimal.yml
```

## Documentation

- **Run it:** [onboarding](docs/onboarding.md), [deployment](docs/deployment.md), [behind Coolify](docs/coolify.md), [configuration](docs/configuration.md), [workers](docs/workers.md), [accounts](docs/accounts.md), [several organizations](docs/tenancy.md), [GitHub App](docs/github-app.md), [operate it](docs/operate.md), [Windows jobs](docs/windows-jobs.md), [upgrades](docs/upgrades.md)
- **Write pipelines:** [reference](docs/pipeline-schema.md), [what a job runs in](docs/jobs.md), [recipes](docs/recipes.md), [caches](docs/cache.md), [secrets](docs/secrets.md), [schedules](docs/schedules.md), [flaky tests](docs/flaky-tests.md)
- **Integrate:** [CLI](docs/cli.md), [HTTP API](docs/api.md), [MCP](docs/mcp.md)
- **Contribute:** [architecture](docs/architecture.md), [development](docs/development.md), [open work](TODO.md)

## Contributing

Bug reports and focused pull requests are welcome. Please open an issue before a large feature or an architecture change, and say in the pull request when AI helped to write it.

## License

[MIT](LICENSE)
