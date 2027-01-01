# Pipelines

A pipeline is a file in your repository, `.sentinel.yml` unless the repository's settings name another. It says which events start it and which jobs run. A key Sentinel does not know is an error with its line, never ignored.

```yaml
schema: 1
on:
  push: {branches: [main]}
  pull_request: {branches: [main]}
jobs:
  test:
    image: rust:1
    steps:
      - id: test
        run: cargo test --locked
```

`sentinel pipeline validate FILE` checks a file on any machine with the same compiler the server uses. [Recipes](recipes.md) shows caches for common toolchains, and a repository without a pipeline is offered [one that fits](sources.md#the-first-pipeline).

## All keys

```yaml
schema: 1                       # required
on: [push, pull_request, merge_group, tag, delete, manual, schedule]   # required; one or more
concurrency:
  group: "${{ repo.id }}:${{ event.key }}"
  cancel_in_progress: true
inputs: {}                      # values for a manual run
paths: ["!docs"]                # the files this pipeline is about; at most 32
jobs:                           # 1 to 64; names [a-z0-9][a-z0-9_-]*, at most 64 characters
  test:
    image: rust:1-bookworm      # required
    needs: [other]              # at most 32 jobs that must finish first
    if: event.name == 'push'
    paths: [src, "*.toml"]      # the files this job is about; at most 32
    matrix: {jdk: ["17", "21"]} # one job per combination
    runs_on:
      arch: amd64               # or arm64
      labels: [egress]          # at most 8; the worker must have all of them
      isolation: container      # or microvm; unstated, the worker's default
      os: linux
    resources: {cpu: 4, memory: 8GiB, disk: 20GiB}
    timeout: 20m                # default 1h, at most 24h
    env: {NAME: value}          # at most 64
    services:                   # at most 8 containers beside the job
      postgres:                 # the host name the job reaches it by
        image: postgres:17
        env: {POSTGRES_PASSWORD: example}
        ready: pg_isready -h localhost   # succeeds once it can be used
        timeout: 1m             # until then; at most 10m
    workdir: crates/app
    checkout:
      history: shallow          # or full, or {depth: 50}
      repositories: []
    secrets: [DEPLOY_TOKEN, CERT, OCI_AUTH]   # everything the job uses; at most 16
    registry_auth: OCI_AUTH     # the secret that opens the image's registry
    permissions: {contents: write}   # a GitHub token for the job; none without it
    locks: [db/staging]         # at most 4
    approval: {ask: "Deploy?"}  # the job waits until somebody says yes
    repeatable: true            # default false; its steps may run twice after a fault
    may_fail: true              # default false; a failure does not fail the run
    docker: true                # default false; a Docker engine for the job, in a microVM
    cache: []                   # at most 8
    steps:                      # required; 1 to 64, in order, in one container and workspace
      - id: test                # required, unique in the job
        run: cargo test         # required; at most 4 KiB
        if: event.ref == 'refs/heads/main'
        shell: sh               # or bash; on Windows pwsh, powershell or bash
        env: {NAME: value}
        workdir: tests          # below the job's
        timeout: 5m             # at most the job's
        may_fail: true          # default false; a failure does not fail the job
        secrets: [DEPLOY_TOKEN] # as an environment variable of that name
        secret_files: {CERT: tls/client.pem}   # as /run/sentinel-secrets/tls/client.pem
        outputs: [version]
    outputs: [version]          # step outputs that other jobs may read
    artifacts: []               # at most 8
    handoff: []                 # at most 8 artifacts of other jobs
    reuse: {}                   # serve an earlier result instead of running
    finalize: {run: ./clean.sh, timeout: 30s}
pipelines: {}                   # more pipelines in the same file
```

### Job keys

| Value | Form |
|---|---|
| Duration | `30s`, `20m`, `1h30m`, `2d` |
| Size | `512MiB`, `8GiB` |
| CPU | Whole cores, or a quoted decimal with at most three places: `"0.5"` |
| Path | Relative, without `..`, `//`, a leading `./` or a trailing `/`. A cache path may be absolute |
| Environment name | `[A-Za-z_][A-Za-z0-9_]*` |
| Secret name | `[A-Z_][A-Z0-9_]*` |

| Resource | Default | Minimum | Maximum |
|---|---|---|---|
| `cpu` | 2 | 0.25 | 64 |
| `memory` | 4 GiB | 128 MiB | 256 GiB |
| `disk` | 10 GiB | 1 GiB | 1000 GiB |

Only `true`, `false`, `null` and decimal integers have a type in YAML here; `yes`, `on` and `1.0` are text. Anchors, aliases, tags and duplicate keys are errors. A file has at most 256 KiB, 16 levels, 10,000 values and 1,024 steps in all.

A job without a matching worker waits; the queue shows why. Jobs have no network unless they run on a worker with the label `egress`. `os: windows` needs a worker that has [a Windows image](#windows-os-windows).

In a microVM a 32-bit program that was built without large-file support cannot look at the files of the image: it says `Value too large for defined data type`. Run such a job with `isolation: container`.

## Source policies (`on:`)

The list form takes every branch or tag. The mapping form filters:

```yaml
on:
  push: {branches: [main, "release/*"]}
  tag: {tags: ["v*"]}
  pull_request: {branches: [main]}     # the base branch
  merge_group: {branches: [main]}      # the base branch
  delete: {branches: ["feature/*"]}    # the deleted branch; `tags` for tags, without both every one
  manual: true                         # a person or the API starts it
  schedule: true                       # a schedule may start it
```

`*` matches within one part of a name, `**` across parts: `release/*` does not match `release/1.0/x`, `release/**` does. A filter has at most 32 patterns; leave the key out to take every ref.

`delete` runs after a branch or tag was deleted, for example to take down its preview. The file on the default branch decides, and its newest commit is built ([deletions](intake.md#deletions)).

There is no counterpart to GitHub's `workflow_run`: a job that has to wait for others names them in `needs`, in the same pipeline.

When a schedule fires is set for the repository, not in the file ([schedules](schedules.md)). If GitHub's merge queue requires the check, declare `merge_group` beside `pull_request` ([merge groups](intake.md#merge-groups)).

## Images

Name an image as in Docker: `rust:1` is `docker.io/library/rust:1`, and no tag means `latest`. When a run is created, Sentinel asks the registry which digest the tag names and records it. All jobs, attempts and reruns of that run use that digest; a new run asks again. `GET /runs/{id}/sources` shows the digests. To use the same image in every run, name it by digest.

- An answer is used for 60 seconds. If the registry is down or limits requests, the last answer of the past 24 hours counts. Without one, the event waits, for up to 6 hours: a registry that limits requests is asked again when it says, and one that says nothing after a minute. Then the pipelines that need the image fail with `image_unresolved`. Docker Hub limits each address, and an account by itself: a login in `registry_auth` counts apart from everybody else on the controller's address.
- A private image needs `registry_auth`, a [secret](secrets.md) the job also lists under `secrets`. A run started with a [pipeline that was sent along](secrets.md#which-runs-get-secrets) can use public images only.
- The same holds for the images of `services:`; a private one uses the job's `registry_auth`.
- Images are looked up when the run is made, also those of a job that waits for an [approval](#approvals-approval), so its `registry_auth` is read before anybody answers. A login that is [only for approved jobs](secrets.md#only-for-jobs-that-somebody-approved) is not: name such images by their digest, or the pipeline fails with `image_unresolved`.
- Registries are asked over HTTPS at public addresses. An internal registry has to be approved in the setting `source_destinations`, as `https://host[:port]` ([settings](configuration.md#settings)); otherwise name its images by digest.

## Services (`services:`)

A database or another server that runs beside the job in a container of its own:

```yaml
test:
  image: rust:1
  env: {DATABASE_URL: "postgres://postgres:example@postgres/app"}
  services:
    postgres:
      image: postgres:17
      env: {POSTGRES_PASSWORD: example, POSTGRES_DB: app}
      ready: pg_isready -h localhost
    redis:
      image: redis:8
      ready: redis-cli ping
  steps:
    - {id: test, run: cargo test}
```

The job reaches each service by its name, on the port the server listens on, also without a network. Nothing has to be published. Services start while the job's checkout and image are prepared, and the first step waits until `ready` has succeeded in every one of them. `ready` is a command for the service's own shell; without it a service counts as ready once it has started. `timeout` is how long `ready` may fail, counted from its first try, and never more than the job's own. For PostgreSQL say `-h localhost`: while it sets itself up it answers on its socket only. For RabbitMQ say `test -s /var/lib/rabbitmq/.erlang.cookie && rabbitmq-diagnostics -q ping`: its tools would otherwise make that file before the server does, and the server could not read it.

- **Limits.** The job and its services share the job's `resources`.
- **Data.** What a service writes counts against the job's `disk` and is gone when the job ends. The volumes its image declares are kept in memory and count against `memory`.
- **Command.** `command` replaces the image's own and is given to its entry point: `command: -c max_connections=200` for PostgreSQL, `command: -js` for NATS. No shell reads it. An argument with a space, a quote or a `$` needs a list: `command: [redis-server, --requirepass, "a b"]`.
- **Ports.** All containers of a job share one network, so two services cannot listen on the same port. Give the second another one, for PostgreSQL with `PGPORT`.
- **Rights.** A service gets what it needs to prepare its data directory and then become another user, and nothing more.
- **Failure.** When a job fails, the last 50 lines of each service's log stand under the step that failed. A service that ends before it is ready, is not ready in time or cannot start fails the job before its first step. One that ends later does not fail the job by itself; a step that needs it does. Its log is shown also when the job passes.
- **Values.** `env` and `command` are plain text in the file, in which only `${{ matrix.NAME }}` is replaced. A service cannot have secrets, so use made-up passwords.
- A job with services runs in a container, whatever the worker's default is. `isolation: microvm` is refused, and so are `reuse` and [`docker`](#docker-docker); a job with `docker` starts its servers with Compose.

## Steps and shells

`sh` runs the text with `/bin/sh -e`, so the first failing command fails the step. `bash` runs it with `bash -e -o pipefail` and has to be in the image. What `$0` holds is not defined. Exit status 0 passes. After a failed step only the steps run whose [`if` asks for it](#when-a-step-runs).

A step's `env` overrides the job's. Sentinel's own `SENTINEL_*` variables cannot be overridden. [Variables](#variables) lists them and shows how a step gets the branch, the tag or an input. The workspace, `/tmp` and cache paths are writable; the rest is [only in a microVM](jobs.md#the-image).

Before and after a step that uses secrets, every process that earlier steps left running is stopped. The job's [services](#services-services) keep running.

## Windows (`os: windows`)

A worker takes such a job when its operator has [built a Windows image](windows-jobs.md) there. Where none has, the job waits.

```yaml
desktop:
  runs_on: {os: windows, labels: [egress]}
  steps:
    - {id: test, run: cargo test}
```

- **No `image`.** A job runs in a machine of its own, made from what the worker's operator built. `runs_on.labels` choose between workers.
- **Shells.** `pwsh`, PowerShell 7, is the default. A command of its own or a program that fails ends the step there, as in `sh -e`, and the step has the program's exit code. That holds for `a || b` too: write `try { a } catch { b }`, and `exit 0` at the end if the last program's code should not count. For a program such as `robocopy`, whose other codes are no failures, set `$PSNativeCommandUseErrorActionPreference = $false` first and look at `$LASTEXITCODE` yourself. PowerShell **goes on after a script file that ends with `exit 3`**, after `Start-Process` and after `Start-ThreadJob`: write `./build.ps1; if ($LASTEXITCODE) { exit $LASTEXITCODE }`, or let the script end with `throw`. It also goes on when a program fails in the default value of a function's parameter, and a script that sets the preference to `$false` and then leaves with `return` ends green whatever failed: leave with `exit $LASTEXITCODE`. `powershell` is the Windows PowerShell 5.1 that every Windows has. It **does not notice a program that fails** before the last one: write one program to a step, or check `$LASTEXITCODE` after each. `bash` has to be in the image. In the `bash` of Git for Windows a program's 256, or a multiple of it, counts as a success: use PowerShell for a program that ends with a count.
- **Paths** are written as everywhere here, with `/`. `/x/y` is `C:\x\y`, and the workspace is `C:\workspace`.
- **Secrets** come as variables only: `secret_files` is refused, and so are `docker`, `services`, `registry_auth` and `reuse`.
- [Values from the run](#variables) reach no variable that chooses what a shell starts either: besides the names listed there, `PATHEXT`, `COMSPEC`, `TEMP`, `TMP`, `PS*` and those of Windows' own directories, in any case.

## Docker (`docker:`)

A job with `docker: true` has a Docker engine of its own, for building images, Compose and Testcontainers:

```yaml
image:
  image: rust:1
  docker: true
  runs_on: {labels: [egress]}
  secrets: [REGISTRY_PASSWORD]
  steps:
    - {id: build, run: docker build -t registry.example.com/app .}
    - {id: test, run: docker compose up --exit-code-from tests}
    - id: push
      if: event.ref == 'refs/heads/main'
      secrets: [REGISTRY_PASSWORD]
      run: |
        trap 'docker logout registry.example.com' EXIT
        echo "$REGISTRY_PASSWORD" | docker login -u ci --password-stdin registry.example.com
        docker push registry.example.com/app
```

The engine runs before the first step, and every client finds it at the usual place, `/var/run/docker.sock`. The job's image needs nothing: `docker` with Compose and Buildx is there, unless the image has its own. Paths in `-v` are the job's paths, and a published port is on `localhost`.

- **It needs a microVM**, because who controls a Docker engine controls the machine it runs on. The job waits for an amd64 worker with KVM, and the queue says so when there is none; `isolation: container` is an error.
- **Limits.** The job's `memory` holds for all containers together, and its `disk` for images and volumes. What a container writes to `/tmp` of the job is in memory.
- **Network.** Containers reach what the job reaches. Without `egress` nothing can be pulled; `docker load` and `FROM scratch` work.
- **A step with `secrets` starts and ends without containers**, like without any other process an earlier step left running. The same holds after a step that ran out of time. Images, volumes and networks stay. Start what such a step needs in the step itself.
- **`docker login` writes the password to `~/.docker/config.json`**, where every later step of the job can read it. The `trap` above removes it however the step ends.
- **There is no setting for it.** Every amd64 worker with microVMs gives an engine to any job it may run.
- A job that breaks its engine has none from then on: its next steps say so in their log, and those that call `docker` fail.
- Nothing is kept for the next job. [Recipes](recipes.md#docker-layers) shows how to cache layers. `reuse` cannot be combined with `docker`.

## GitHub token (`permissions:`)

A job that names permissions gets a GitHub token for its own repository with exactly these, in `GITHUB_TOKEN` and `GH_TOKEN` of every step. A job that names none gets no token. `git` and `gh` in the image use it without a word in the pipeline:

```yaml
jobs:
  release:
    image: ghcr.io/acme/release-tools:1
    runs_on: {labels: [egress]}
    permissions: {contents: write}
    if: event.ref == 'refs/heads/main'
    steps:
      - id: release
        run: gh release create "v$(cat VERSION)" --target "$SENTINEL_SHA" --generate-notes
```

| Permission | `read` | `write` | For example |
|---|---|---|---|
| `contents` | yes | yes | Push commits and tags, make releases |
| `pull-requests`, `issues` | yes | yes | Open them and comment |
| `packages` | yes | yes | See the note below |
| `actions`, `attestations`, `deployments`, `discussions`, `pages`, `security-events` | yes | yes | |
| `checks`, `statuses` | yes | no | A job that wrote them could turn its own result green |

- **`read`**: every run whose pipeline is the file of its commit: an event, a schedule, polling, or a [run started by hand](cli.md#runs-jobs-and-logs) without a pipeline of its own. Pull requests from forks never run.
- **`write`**: such a run on a ref the repository's administrators allow, which are the default branch and all tags unless they [chose others](sources.md#where-jobs-may-write). A request with only the [hook secret](intake.md#hook-secrets) is not enough.
- **`write` started by hand**: also needs a starter who may publish: an organization administrator, whoever has write access on GitHub where [members come from there](accounts.md), or an account, service accounts included, that was given `publish`. Whoever does not get a token is told what to change.
- **The App must have the permission**, or the pipeline does not run and the check says how to [grant it](github-app.md#let-jobs-write).
- **It ends with the job.** GitHub ends it after one hour in any case, so publish early in a long job, or in a job of its own.
- **What a job pushes** starts no run on a ref where jobs may write, or a job that pushes would start itself for ever ([loops](intake.md#what-a-job-does-with-its-token)).
- With `contents`, Git 2.31 or newer asks a credential helper that is set in the step's environment, and the checkout has a remote `origin`. The token is not in the address, in `.git` or in an argument. A job with its own `GIT_CONFIG_COUNT` keeps those entries.
- `GITHUB_TOKEN`, `GH_TOKEN` and `GH_ENTERPRISE_TOKEN` cannot be names in `env` or `secrets` of a job. `finalize` does not get the token.
- Changing files in `.github/workflows` needs a permission that jobs cannot have.
- GitHub documents its package registry only for personal access tokens and the token of GitHub Actions, not for the tokens of an App. Try `packages` before you rely on it.

## Expressions

`if` takes an expression, with or without `${{ }}`. `concurrency.group`, a cache `key` and the values in `env` are text with `${{ }}` in it. In `run` and `image` only `${{ matrix.NAME }}` is replaced.

| Value | Meaning |
|---|---|
| `event.name` | `push`, `tag`, `pull_request`, `merge_group`, `delete`, `manual` or `schedule` |
| `event.sha` | The commit that is built; for a pull request, its merge into the base branch |
| `event.ref` | The full ref: `refs/heads/main`, `refs/tags/v1`, `refs/pull/7/merge` |
| `event.branch` | The branch whose own commit is built (`main`): a push, a manual run, a schedule or a deletion (the default branch), else `null` |
| `event.tag` | The tag that is built (`v1`), else `null` |
| `event.base_ref` | The base branch of a pull request or merge group (`main`), else `null` |
| `event.head_ref` | The branch a pull request wants to merge, else `null` |
| `event.pr_number` | The number of the pull request, else `null` |
| `event.base_sha` | The commit of the base branch that GitHub named for a pull request or merge group, else `null` |
| `event.previous_sha` | The commit the pushed branch had before, or the deleted branch or tag at its end; `null` for a new branch and for every other event. [Do not run what it holds](intake.md#deletions) in a job with secrets |
| `event.deleted_ref` | The full ref that was deleted (`refs/heads/feature/a`), else `null` |
| `event.actor` | The display name of the account that started a manual run, else `null`. Accounts choose it themselves: show it, do not decide by it |
| `event.key` | A short name for the event's stream: the branch (`main`), `tag:v1`, `pr-7`, `manual`; after a deletion that of the branch or tag that is gone |
| `repo.id`, `repo.name`, `run.id`, `job.id`, `job.name` | |
| `needs.JOB.result` | How a job in `needs` ended |
| `inputs.NAME`, `matrix.NAME` | See [inputs](#inputs) and [matrices](#matrices) |

Operators are `==`, `!=`, `!`, `&&`, `||` and parentheses. Text is in single quotes. Functions are `success()`, `failure()`, `always()`, `cancelled()`, `contains(a, b)`, `starts_with(a, b)`, `ends_with(a, b)` and `hash_files('pattern', ...)`. A misspelled name, a comparison that can never be true and a condition that is not a boolean are errors when the file is compiled.

`hash_files` hashes the matching files of the checkout ([details](hash-files.md)). It works in step conditions and cache keys, not in a job's `if` or in `concurrency`. No match is an error. `null` in text is an error too, except as the whole value of a [variable](#variables).

### When a job runs

| Condition | The job runs when |
|---|---|
| None | Every job in `needs` passed, or was skipped by its own `if` or by [`paths`](#path-filters) |
| Without a status function | The same, and the condition is true |
| With `success()`, `failure()` or `always()` | The condition is true, however `needs` ended |

```yaml
deploy:  {needs: [test], if: "event.ref == 'refs/heads/main'"}   # with image and steps
notify:  {needs: [test], if: failure()}
cleanup: {needs: [test], if: always()}
```

Otherwise it is skipped. Nothing new starts in a cancelled run, `always()` included, so `cancelled()` alone is an error.

### When a step runs

In a step's `if`, `success()` and `failure()` speak of the steps before it in the same job.

| Condition | The step runs when |
|---|---|
| None, or one without a status function | No step before it failed, and the condition is true |
| With `success()`, `failure()` or `always()` | The condition is true, also after a failed step |

```yaml
steps:
  - {id: test, run: ./test}
  - {id: logs, run: ./collect-logs, if: failure(), timeout: 1m}
  - {id: down, run: ./stop-services, if: always()}
```

- The job keeps the first failure. A step that passes afterwards does not turn it green, and one that fails does not replace the reason.
- Such steps also run after a step or the job ran out of time. After the first failure the remaining steps together have what is left of the job's `timeout`, and at least 10 minutes; each also keeps its own `timeout`.
- They do not run after a cancellation, when the job used more disk than it declared, or when its container or microVM is gone.

## Allowed failures

A job or a step with `may_fail: true` holds nothing up when it fails:

```yaml
nightly: {image: "rust:nightly", may_fail: true, steps: [{id: test, run: cargo test}]}
test:
  image: rust:1
  steps:
    - {id: lint, run: cargo clippy -- -D warnings, may_fail: true}
    - {id: test, run: cargo test}
```

The result is `allowed_failure`, for the step, for its job and for the run. It is not `passed`, and is never shown as that; it is not `failed` either. A worse result of another job wins.

- **After such a step** the next ones run as if it had passed: `success()` stays true and `failure()` false. Its outputs and the artifacts that wait for it are missing.
- **After such a job** the jobs that need it run, and `failure()` is false for them. `needs.nightly.result == 'allowed_failure'` tells the difference.
- **For a job** every failure is allowed, also a timeout or a lost worker; the reason is kept. **For a step** only its own: a command that fails, is killed, runs out of memory or exceeds the step's `timeout`. A cancellation, the job's own time and disk limits, and faults of the machine are not.
- On GitHub the checks are [neutral](checks.md#conclusions), which a required check accepts.

## Path filters

`paths` says which files a pipeline or a job is about. When a change touches none of them, the job is skipped:

```yaml
paths: ["!docs", "!**/*.md"]        # the whole pipeline: everything but the documentation
jobs:
  server: {paths: [server, shared, Cargo.lock]}   # with image and steps
  web: {paths: [web, shared]}
```

- The name of a directory covers everything in it. `*` matches within one part of a path, `**` across parts: `*.md` is a file at the top, `**/*.md` one anywhere. `!` takes files out again, wherever it stands in the list; with nothing but `!` patterns, all other files count.
- A job runs when one changed file counts for the pipeline and one for the job. A moved file counts under both names.
- [Matrix](#matrices) values may be used: `paths: ["apps/${{ matrix.app }}"]`.

| Event | Compared with |
|---|---|
| Pull request | The base branch: every file that merging would change |
| Merge group | The commit the group is built on |
| Push to a branch | The commit of the last run of this pipeline for a push to the branch in which nothing failed, not even something that [may](#allowed-failures) |
| Tag, manual run, schedule | Nothing: every job runs |

A push is not compared with the commit before it. That one may have failed, been cancelled or never run, and what it broke would then be left out of every later run.

**In doubt, everything runs**: when there is no such commit, when the repository no longer has it, when more than 3,000 files changed or a name is not UTF-8, and when the pipeline file itself changed.

A job that is left out waits for its `needs`, then ends as skipped. The jobs behind it run as if it had passed, so one that needs its outputs or artifacts should have the same `paths`. A rerun of a job before it does not change the decision; a rerun of the skipped job itself runs it. On GitHub its check is `skipped`, which [satisfies a required check](checks.md#conclusions).

## Variables

Every step has these, and `CI=true`:

| Variable | Holds |
|---|---|
| `SENTINEL_SHA` | The commit that is built |
| `SENTINEL_RUN`, `SENTINEL_JOB`, `SENTINEL_ATTEMPT` | The ids of the run, the job and this attempt |
| `SENTINEL_WORKSPACE` | The directory of the checkout |
| `SENTINEL_OUTPUT` | The file for [declared outputs](#declared-outputs), in jobs that use them |
| `SENTINEL_SUMMARY` | The file for the step's [summary](#summaries) |
| `SENTINEL_PATH` | The file for [directories that later steps find programs in](#tools-for-later-steps) |

Everything else about the event, and the inputs of a manual run, a job asks for by name in `env`:

```yaml
release:
  env:
    TAG: "${{ event.tag }}"
    TARGET: "${{ inputs.target }}"
  steps:
    - {id: publish, run: './publish.sh "$TAG" "$TARGET"'}
```

- **Only what a job names is set.** A [task result](#task-results) is found again only under the same values. If every step had all of them, each commit would make every result useless; if they were set without counting, a result made for one tag could be served for another.
- **`run` takes no such values.** Branch names and inputs are text that others choose, and in a script they could run as commands. In a variable they stay text. Write `"$TAG"` with the quotes.
- **A value that does not exist leaves the variable unset**, also when the job or the image sets one of that name. `${TAG:-none}` gives it a default. Such a value has to stand alone: `"v${{ event.tag }}"` is an error when the file is compiled.
- A value may use everything in the table above, the operators and the text functions, but not `success()`, `failure()`, `always()`, `cancelled()` or `hash_files`. It has at most 4 KiB.
- `SENTINEL_*`, `CI`, `PATH`, `HOME`, `ENV`, `IFS`, `PS4`, `SHELLOPTS`, `BASHOPTS`, `BASH_*`, `LD_*`, `UID`, `EUID` and `PPID` take no value from the run, because they decide what the shell does before your command starts.

Files in a [cache](#caches) are found by the `key` you write. If they depend on such a value, put it into the key as well.

## Approvals (`approval:`)

A job with `approval` waits until a person lets it go on:

```yaml
deploy:
  image: alpine:3
  needs: [test]
  approval:
    ask: Deploy to production?   # one line, at most 200 bytes
    by: admins                   # default; or members
    not_author: true             # default false
    timeout: 2d                  # default 7d, at most 30d
  secrets: [DEPLOY_TOKEN]
  steps: [{id: deploy, run: ./deploy.sh}]
```

It asks when everything before it has ended and its `if` is true. Until somebody answers, it takes no worker and no lock, no secret is read for its steps, and other runs of its [concurrency group](#concurrency) go ahead.

| | |
|---|---|
| Who may answer | `admins`: the administrators of the organization. `members`: everybody who may start and cancel runs of the repository. Always a person, never a service account |
| With `not_author: true` | Not the person who pushed or started the run ([who that is](#who-counts-as-the-author)) |
| Approved | The job is queued |
| Refused | It ends as canceled, with the reason. What needs it is skipped |
| No answer within `timeout` | It ends as canceled |
| Another run in between | With `cancel_in_progress: true` a newer run of the group cancels the waiting one |

A run that asked has no usual time and does not count for that of others: its length is that of the answer. Its jobs keep theirs.

A rerun of the job asks again, and so does one of a job before it: the question, or an approval with which no worker has begun yet, is withdrawn, and the job asks anew once that has ended. An answer is for the question that was shown and for no later one. When Sentinel itself runs the job again after a [fault](#running-again-after-a-fault-repeatable), the answer stays: it is the same job at the same commit. `${{ matrix.NAME }}` works in `ask`, and each job of the matrix asks for itself.

Answer on the page of the run, with [`sentinel run approve`](cli.md#runs-jobs-and-logs) or over the [API](api.md#runs-and-jobs). A pull request from a fork never runs, so it cannot ask either.

An answer needs no fresh sign-in, and a personal token or an app that may start runs for somebody can answer for them. Give such a token only the access it needs.

An approval is part of the file, so whoever can push can also remove it. To hold against that, keep what the job needs from it: a secret can be [given only to approved jobs](secrets.md#only-for-jobs-that-somebody-approved), and then a job without the approval fails before its first step. The question is text of the file too, so look at the commit before you answer. Beside it whoever may answer sees what the commit does not say: which secrets only approved jobs get, and the [inputs](#inputs) of the run.

### Who counts as the author

For `not_author`, whoever started a run by hand is its author, and for a run from GitHub the person whose push or pull request it is. Sentinel knows that person by the GitHub account linked to theirs, so only somebody whose link is older than the run can answer. An account linked later counts for later runs. Of somebody with two GitHub accounts Sentinel knows only what is linked: a push with the other one looks like somebody else's. A run that a [schedule](schedules.md) or a service account started, an App's bot pushed or [polling](intake.md#ref-polling) found has no person Sentinel could name, and whoever answers may have written what it runs. So nobody can answer it. Start a new run by hand, whose author you then are, and somebody else answers, or leave `not_author` out.

## Concurrency

A run waits until the older runs of its repository with the same `group` have ended. With `cancel_in_progress: true` a newer run cancels the older one. A run that waits for an [approval](#approvals-approval) lets newer ones pass, so one that is approved late may start after them.

## External resources (`locks:`)

A lock gives a job something outside Sentinel for itself: a database, a host, a device. The names are shared by all repositories of the tenant.

```yaml
locks:
  - db/staging                      # waits at most 10 minutes
  - {name: "device:rig-1", wait: 30m}   # at most 24h
```

The job holds its locks from the moment it goes to a worker until its attempt ends. If it cannot have them in time, it fails with `resource_lock`. A name has at most 128 characters from `A-Z a-z 0-9 . _ : / -`.

## Running again after a fault (`repeatable:`)

A job that Sentinel lost, because a worker died, its disk was full or a registry did not answer, runs again by itself at most twice, if that is safe:

- If its worker reports that preparation failed, no step has run. It always runs again. That includes a service the machine could not start, an image pull whose registry sends nothing for 60 seconds, and one that takes longer than 15 minutes.
- If its worker is stopped or restarted in the regular way before the first step, the job goes back to the queue, without a pause and without counting as one of the two.
- If its worker is gone, because it was killed or cut off, or was restarted while steps ran, or if the microVM around the steps was killed, nobody knows how far the steps came. The job runs again only with `repeatable: true`. Say so for a build or a test, not for a job that deploys, publishes or notifies: its steps could do that twice.

It rests for 3 seconds before the first rerun and 12 before the second, and the worker that lost it last leaves it to others for 10 seconds more. A failed step, a timeout, a cancelled job and a job that is refused its secrets never run again by themselves, and neither does a job whose worker is still there and reports a fault after the first step began, because a step can bring that about. On GitHub the checks stay in progress in between, with the title "Running again". Each lost attempt keeps its log and is listed in `earlier` on the job ([API](api.md#a-run)).

## Checkout

The workspace holds the repository at the run's commit, without history. `history: full` or `{depth: N}` (at most 10,000) fetches more.

```yaml
checkout:
  history: full
  submodules: true                  # default false
  lfs: true                         # default false
  repositories:                     # at most 8
    - {repo: shared, path: vendor/shared, ref: refs/heads/main, history: {depth: 50}}
```

`repo` is the name of another repository of the same tenant as Sentinel shows it, without an owner: `shared`, not `acme/shared`. `ref` is a full branch or tag name that its source allows. The paths must not contain one another. The commit is chosen once per run, so a rerun builds the same one ([repositories](sources.md#additional-checkouts)).

`submodules: true` fetches the submodules and theirs, each at the commit its parent names and without history. They are fetched as anybody could. For private ones, name their repositories, which have to belong to the same tenant: `submodules: {private: [engine]}`. They count towards the eight.

`lfs: true` replaces the pointers of the run's own repository by the files in Git LFS. In submodules and additional repositories they stay pointers.

[Submodules and Git LFS](sources.md#submodules-and-git-lfs) has the limits and where each credential goes. A job with `submodules` cannot have `reuse`.

## Caches

```yaml
cache:
  - name: crates
    class: downloads                # or dependencies (default), compiler
    key: "crates-${{ hash_files('Cargo.lock') }}"
    paths: [/cache/cargo]           # at most 32
```

The paths of a job's caches must not contain one another.

The class decides when an entry may be used: `dependencies` only under exactly the same key, the other two also when the hash at the end of the key changed. [Recipes](recipes.md) says which to pick, [cache](cache.md) how it works.

## Artifacts

```yaml
artifacts:
  - name: release
    paths: ["target/release/app", "dist/**"]
    when: success                   # default; or failure, always, step:ID
    retain: 7d                      # default; 1d to 365d
    required: true                  # default false
    class: standard
```

`when: step:ID` publishes as soon as that step passes, while later steps run. An artifact consists of regular files that no longer change, and of no links. A `required` one that the job did not leave that way fails it with `artifact_missing`, and one that Sentinel could not store ends it as `infra_failed`; an optional one never does either. `class` is one of the deployment's [retention classes](operate.md#storage), which can shorten `retain`. An artifact is not published when one of its file names holds a backslash, a colon or a control character.

### Artifact handoff

```yaml
package:
  needs: [build]
  handoff:
    - {from: build, artifact: release}
```

Before the first step runs, the files are back where they were in the job that made them: `dist/app.js` is `dist/app.js` again, in place of a file of that name in the checkout. With `into: built` the whole path goes below that directory, `built/dist/app.js`, which keeps two artifacts apart. Nothing is written in a `.git` directory: an `into` that names one is an error in the file, and an artifact that holds one fails the job. If the artifact is missing, expired or damaged, the job fails without running. Each may have at most 1 GiB.

## Declared outputs

A step writes short values to the file `$SENTINEL_OUTPUT`, one `name=value` per line, for names in its `outputs`:

```yaml
version:
  outputs: [version]
  steps:
    - id: read
      run: echo "version=$(cat VERSION)" >> "$SENTINEL_OUTPUT"
      outputs: [version]
    - id: show
      run: echo "$SENTINEL_OUTPUT_VERSION"
publish:
  needs: [version]
  steps:
    - id: push
      run: ./publish.sh "$SENTINEL_OUTPUT_VERSION_VERSION"   # job name, then output name
```

In variable names letters are upper case and `-` becomes `_`. A value has at most 1 KiB, a step at most 8 outputs, the steps of a job 16 together, and a job passes on at most 8. Everyone who may read the run sees them, so a step that writes one of its secrets fails.

## Tools for later steps

A step that installs a tool writes the tool's directory to the file `$SENTINEL_PATH`, one per line. The steps after it and the [finalizer](#bounded-finalizers) then have it on their `PATH`:

```yaml
steps:
  - id: install
    run: |
      ./install-tool.sh --to "$HOME/tool"
      echo "$HOME/tool/bin" >> "$SENTINEL_PATH"      # pwsh: "$HOME\tool\bin" >> $env:SENTINEL_PATH
  - id: use
    run: tool --version
```

- The step that writes it does not see it itself, and only a step that passed adds anything.
- The directories go in front of `PATH`, the one written last first. **In a step with `secrets` or `secret_files` they go behind it**: the tool is found there, but it does not replace a program of the same name that the image has. To use such a one there, name it with its whole path. An earlier step can still [change the files that a later one runs](secrets.md#give-it-to-a-job).
- Each line is the absolute path of one directory, without `:` on Linux and without `;` or `"` on Windows, where it starts with a drive: in `bash` write `cygpath -w`'s answer. Variables and `~` are not replaced. A step that leaves another line, or something that is not a file, fails.
- A step may write 8 KiB, and the steps of a job may add 32 directories and 8 KiB together.

For a value there are [declared outputs](#declared-outputs), whose variables have names of their own. No file sets any other variable for later steps: names such as `LD_PRELOAD`, `BASH_ENV` or `NODE_OPTIONS` decide what a program runs, and no list of them is complete. A variable that all steps need belongs in the job's `env`.

## Summaries

A step that writes Markdown to the file `$SENTINEL_SUMMARY` puts it on the page of the run, under its job:

```yaml
- id: coverage
  run: |
    make coverage
    { echo "| File | Lines |"; echo "|---|--:|"; ./coverage-table.sh; } >> "$SENTINEL_SUMMARY"
```

Every step has a file of its own, and nothing has to be declared. The summaries are read when the last step has ended, also when a step failed or ran out of time.

- Headings, lists, tables, code and links to `http` and `https` are shown. HTML appears as the text it is, except `<br>`; a picture becomes a link to it.
- A step may write 256 KiB and a job 512 KiB. What is larger is not kept, and a line says so in its place.
- The secrets of the job are masked as in its log.
- They are kept for 90 days, or as long as the organization keeps artifacts if that is less.
- A job whose [task result](#task-results) is reused runs no step and has no summary.

`sentinel run summary RUN` prints them.

## Bounded finalizers

`finalize` runs after the steps, in the same container, whether they passed or not, but not when the job was cancelled. It takes `run`, `shell`, `env`, `workdir` and `timeout` (default 1m, at most 5m and never beyond the job's), and no secrets. Its result is shown but does not change the job's.

## Task results

`reuse` lets a job take the result of an earlier, identical one instead of running. No job does this unless it says so.

```yaml
reuse:
  inputs: [Cargo.toml, Cargo.lock, "crates/**/*.rs"]   # 1 to 16 patterns
  paths: [target/release]                              # 1 to 8 directories that are the result
```

**List every file the job reads.** The result is found again by those files, the commands, the environment with the [values it takes from the run](#variables), the image and the rest of the job's declaration. A file you forget can change without the job running again. A pattern that matches nothing turns reuse off for that run.

It cannot be combined with `secrets`, `permissions`, `docker`, any `if`, a step with `may_fail`, `outputs`, `handoff`, `finalize`, `checkout.repositories` or an artifact with `when: step:ID`. A rerun, and a manual run with `fresh: true`, always executes. More is in [cache](cache.md#reuse-the-result-of-a-whole-job).

## Matrices

```yaml
build:
  matrix:
    jdk: ["17", "21", "25"]         # at most 4 axes of 16 values, 32 combinations
    target: [x86_64, aarch64]
  image: "maven:3.9-eclipse-temurin-${{ matrix.jdk }}"
  steps:
    - {id: build, run: "mvn verify -Dtarget=${{ matrix.target }}"}
```

`exclude` takes combinations away and `include` adds some:

```yaml
  matrix:
    jdk: ["17", "21", "25"]
    target: [x86_64, aarch64]
    exclude:
      - {jdk: "17", target: aarch64}   # this one
      - {jdk: "25"}                    # every one with 25
    include:
      - {jdk: "26", target: x86_64}    # one more
```

- An `exclude` entry names one or more axes. One that matches nothing is an error, and `17` does not match `"17"`.
- An `include` entry is always one more combination and states every axis. Unlike on GitHub it never adds a value to an existing combination. For such a value, leave the axes out and write every combination under `include`.
- The 32 count what is left. Before `exclude`, the axes may make at most 256.

Every combination is a job of its own with its own check, such as `build (17, x86_64)`. They count towards the 64 jobs of a pipeline.

`matrix.NAME` works in `image`, `env`, `paths`, `run`, `if`, a cache `key`, the `ask` of an [approval](#approvals-approval) and the `image`, `env` and `command` of a service, and is an error anywhere else. `needs: [build]` waits for all combinations. `needs.build.result` and `handoff` from `build` are errors, because they would mean several jobs.

## Named pipelines

One file may hold up to 16 more pipelines, each with its own `on`, `concurrency`, `inputs`, `paths` and `jobs`:

```yaml
schema: 1
on: [push]
jobs: {}                            # the unnamed pipeline; may be left out with its on
pipelines:
  release:
    on: {tag: {tags: ["v*"]}}
    jobs: {}
```

An event starts a run of every pipeline that wants it. The unnamed one publishes the checks `sentinel / ci` and `sentinel / JOB`, a named one `sentinel / NAME` and `sentinel / NAME / JOB`; those of a push or a tag [begin with](checks.md#what-is-published) `sentinel (push)` or `sentinel (tag)`. A pipeline therefore cannot have the name of a job of the unnamed one. Concurrency groups are separate for each pipeline.

## Inputs

Values that a person or the API gives a manual run:

```yaml
on: [manual]
inputs:                             # at most 16; names [a-z][a-z0-9_]*, at most 32 characters
  target: {type: string, max_length: 40}             # max_length is required, at most 1024
  workers: {type: integer, min: 1, max: 8, default: 2}
  full: {type: boolean, default: false, description: Also the slow tests}
  profile: {type: choice, values: [debug, release], default: debug}
```

"Start a run" on the page of the repository asks for them in a form; `description`, one line of at most 200 characters, says there what the value is for.

Read them as `inputs.NAME` in `env`, `if`, cache keys and `concurrency.group`. A value outside its bounds is refused before the run exists. An input without a default is required, which is only allowed when `manual` is the pipeline's only event.

## Reruns

A rerun repeats jobs of the same run: the same commit, pipeline, images, inputs and additional checkouts. Jobs that were skipped because the job had failed are decided again. To pick up a change, push it or start a new run.

## Check a file

| Command | Does |
|---|---|
| `sentinel pipeline validate FILE` | Prints nothing and exits 0, or prints where and why it does not compile and exits 1 |
| `sentinel pipeline explain FILE [--json]` | Shows the jobs in order with everything that applies to them, the secrets and registries they need, and which expressions are only known at run time |

Not in the schema: calling a pipeline of another repository (check that repository out and run its scripts), and OIDC tokens for cloud providers (use a secret).
