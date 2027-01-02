# The command line

`sentinel` is one program. This page is for whoever uses it against a controller, by hand, in a script or from an agent, and for whoever [administers a controller's machine](#host-administration) with it.

```sh
sentinel auth login --server https://ci.example.com
sentinel context use acme
sentinel run list --repo app
sentinel log show run_…
```

| Command | For |
|---|---|
| `auth`, `context`, `doctor` | [Signing in](#authentication-and-profiles), and finding out why it does not work |
| `run`, `status`, `wait`, `job`, `log`, `queue`, `workers`, `artifact`, `cache`, `secret` | [Runs and what belongs to them](#commands) |
| `service-account` | [Credentials for machines](#service-accounts) |
| `pipeline validate`, `pipeline explain` | Checking a pipeline file, without a controller |
| `mcp` | The [MCP server](mcp.md) for agents |
| `admin`, `server`, `worker` | On the machine of a [controller](deployment.md) or a [worker](workers.md); Linux only |

Every command explains its options with `--help`.

## Authentication and profiles

```sh
sentinel auth login --server https://ci.example.com     # opens the browser
sentinel auth login --server … --device                 # shows a code to approve on another device
sentinel auth login --server … --grant-file agent.token # a service account's grant; - reads standard input
sentinel auth status
sentinel auth logout                                    # --all for every profile, --forget to drop the entry too
```

A sign-in makes a **profile**: a controller, an account and the organization that `context use` sets. `--profile NAME` or `SENTINEL_PROFILE` picks one, otherwise the last sign-in counts. Without `--scope` a sign-in may read runs, logs, artifacts and caches and start runs. If a command needs more, the refusal shows the sign-in that asks for it.

These options work with every command that talks to a controller:

| Option | Variable | |
|---|---|---|
| `--profile NAME` | `SENTINEL_PROFILE` | The profile to use |
| `--server URL` | `SENTINEL_SERVER` | The controller; with a profile it has to be the profile's own |
| `--token-file PATH` | `SENTINEL_TOKEN` | A fixed credential instead of a profile. It needs a server and is never refreshed |
| `--output text\|json\|ndjson` | | [Output](#output); `--json` is short for the second |

A fixed credential wins over a profile, and an option over its variable. A credential never goes to a server it was not issued by: a `--server` that does not match the profile ends the command before it sends anything. Plain `http://` is accepted for loopback only. For `https://` the authorities in the file `SSL_CERT_FILE` names count, otherwise those the machine trusts, or Mozilla's list on Windows.

`auth logout` revokes the grant on the controller and deletes it here. If the controller cannot be reached, only the local copy goes and the status is 1: the grant then works until it expires or somebody revokes it.

### Credential storage

Windows keeps credentials in the Credential Manager, Linux in files that only you can read. Linux has no keyring support, because most of its users here are servers and agents without one. `SENTINEL_CREDENTIAL_STORE=file` chooses files on Windows too.

Everything else is in `%APPDATA%\Sentinel` or `~/.config/sentinel`, or where `SENTINEL_CONFIG_DIR` points. `profiles.json` in it holds no secret. A directory that others can read, or that is inside a Git work tree, is refused with the commands that put it right.

Commands that run at the same time share one sign-in safely: one of them renews it and the others wait.

### Doctor

`sentinel doctor` checks the configuration directory, the profile, the controller, its public address, the stored credential, and both of its tokens, and prints a fix under each failure. It exits with the status of the first failure and never prints a credential.

## Commands

`--tenant SLUG` names the organization where the profile's own is not meant. Durations are written `90s`, `10m` or `2h`.

### Runs, jobs and logs

| Command | |
|---|---|
| `run dispatch --repo NAME` | Starts a run of the newest commit of the default branch, or of `--ref`; `--sha` for an older one of that ref. The file needs `manual` in `on`. `--pipeline FILE --source URL --sha SHA` runs your own file instead, without a [GitHub token](pipeline-schema.md#github-token-permissions). `--name` if the file has several pipelines; `--input NAME=VALUE` for each [input](pipeline-schema.md#inputs) |
| `run list --repo NAME` | Newest first. `--limit N` (20) or `--all` |
| `status RUN` | The run and its jobs, and in one line what [others say of its commit](checks.md#what-others-say-of-the-commit) on GitHub; also `run status` |
| `run summary RUN` | The [summaries](pipeline-schema.md#summaries) its steps wrote, as Markdown. `--job NAME` for one job |
| `wait RUN [--timeout DURATION]` | Follows a run to its end; also `run wait`. The [exit status](#exit-codes) says how it ended |
| `run cancel RUN`, `job cancel JOB`, `job rerun JOB` | |
| `run approve RUN`, `run refuse RUN --reason TEXT` | Answers a job that waits for an [approval](pipeline-schema.md#approvals-approval). `--job NAME` when several of the run wait. `--asked MS`, as `run status` shows it, answers only that question and not a later one; `run approve` needs it once the job has asked more than once. `run status` also shows whoever may answer the secrets that only an approved job gets, and the run's inputs |
| `log show RUN` | [The log somebody comes for](#log-show): of a run that failed, the step that failed. `--job NAME` for another job, `--all` for all of them |
| `log show ATTEMPT` | The whole log of one attempt; `--failed` for the step that failed |
| `log search ATTEMPT --text TEXT` | Lines that contain the text, at most `--limit N` (100) |
| `cache show ATTEMPT` | What the attempt restored and stored, and why not |
| `queue [--limit N]` | Waiting jobs, oldest first, each with what it waits for: `test is waiting: no worker has the label arm64-large` |
| `workers list`, `workers drain WORKER`, `workers undrain WORKER` | Draining is for platform administrators |

`wait` costs one request every 25 seconds while nothing happens, and sees a change at once.

#### log show

A log is printed as the job wrote it, colour codes included, what went to standard error on standard error. Of a run it is that of the first job that failed; while the run goes on, of the job that has run the longest. A line on standard error says which job and step it is and names the attempt.

| Option | |
|---|---|
| `--follow` | Goes on until the log or the step is complete, and waits for a job that has not started |
| `--step STEP` | One step, by its `id` or its place from 0. The ids of an attempt that still runs are known only by its run: `log show RUN --job NAME --step ID` |
| `--times` | The time of day in UTC before each line: when the controller had stored it. With `json` and `ndjson` it is `at_ms` |
| `--all` | The last attempt of every job, those that failed first, each under a line with its name, and all on standard output. With `ndjson` each item has `job` and `attempt`; `json` is refused, because there is no bound |

For a file without colour codes, with a heading for each step, choose Download all logs in the menu of the run's page.

### Artifacts

| Command | |
|---|---|
| `artifact list RUN`, `artifact show RUN ARTIFACT` | |
| `artifact download RUN ARTIFACT --path ENTRY --out FILE` | One file |
| `artifact download RUN ARTIFACT --all --out DIR` | All of them, at their paths |
| `artifact link RUN ARTIFACT` | A link that needs no sign-in. `--entry ENTRY`, or `--format tar\|zip` for everything; `--expires SECONDS`, 300 unless stated, at most 3600 |
| `artifact upload RUN NAME --path PATH` | A file or a directory, without its symbolic links. `--class`, `--retain SECONDS`, `--mode` |

A download is checked against its digest before it appears under its name. If the connection breaks it goes on where it stopped, also when you run the command again. Whoever has a link has the files, so keep its lifetime short.

An upload is recorded once all of its files have arrived, or not at all. It takes at most 4,096 files and 4 GiB, and a run has each name once. Files the organization already stores are not sent again.

### Secrets

A job gets a secret only if the secret exists **and** is bound to it ([secrets](secrets.md)).

| Command | |
|---|---|
| `secret set NAME` | Creates or replaces. Asks for the value without showing it, or takes `--file FILE` or `--stdin` |
| `secret rotate NAME --if-version N` | Replaces only that version |
| `secret list`, `secret describe NAME`, `secret bindings --repo REPO` | Never the value: nothing can read it back |
| `secret import --env-file FILE` | Up to 100 at once, all or none |
| `secret import-actions --repo REPO` | Brings a repository's secrets [over from GitHub Actions](secrets.md#bring-them-over-from-github-actions), with your own gh. `--environment NAME`, `--only A,B`, `--replace`, `--no-bind`, `--runner LABEL`, `--allow-delete-workflows` |
| `secret bind NAME --repo REPO`, `secret unbind …` | For all jobs that declare it, or `--job JOB`, or `--job JOB --step STEP` |
| `secret allow NAME --repo REPO`, `secret deny …`, `secret allowed NAME` | Which repositories may use a secret of the organization. Bind it there with `--from-tenant`; with `--override-tenant` the repository's own secret of that name wins |
| `secret approval NAME none\|admins\|not-author` | Only for jobs that an administrator [approved](secrets.md#only-for-jobs-that-somebody-approved). Less than now only works in the interface |
| `secret revoke-version NAME VERSION` | Destroys one old value. Deleting the whole secret is for [people in the web interface](secrets.md#change-or-delete-one) |

`--repo REPO` makes it a secret of that repository instead of the organization.

- **Values** are 4 to 65,536 bytes. A shorter one could not be hidden in logs. A file or standard input is taken as it is, with a newline at its end. The file must be readable to you alone. A value on the command line is refused.
- **An import file** has one `NAME=value` per line, in UTF-8. Everything after the first `=` is the value: quotes, escapes and `#` have no meaning. Empty lines and lines that begin with `#` are skipped.
- **`import --preview`** shows what would happen and prints an `--if-versions` option. With it, the import changes nothing if a secret was changed in between.
- **`import-actions`** ends with status 1 if a name was not stored or something at GitHub could not be removed, and with 8 if the run failed. The output says what became of each name.
- **When the outcome is unknown** (status 6) the message has the `--idempotency-key` to repeat the command with. It then returns the first result instead of replacing the secret twice. Agents should pass a key of their own from the start.

### Pipelines

`sentinel pipeline validate FILE` says nothing if the file is right. `sentinel pipeline explain FILE` shows the jobs it makes. Both work without a controller, on files of up to 256 KiB.

## Service accounts

A service account belongs to an organization and is for a machine or an agent. Its administrators create it and issue its grants in the interface, under Service accounts, because that needs a [fresh proof](accounts.md#service-accounts-and-tokens) that a command-line sign-in cannot give. With the scope `tenant:admin` the command line lists and revokes them:

```sh
sentinel service-account grants usr_…
sentinel service-account revoke grt_…
```

On the machine, `sentinel auth login --server URL --grant-file agent.token` uses the grant up and keeps its successor, so delete the file afterwards ([OAuth](accounts.md#service-accounts-and-tokens)).

## Output

Results go to standard output. Notes and errors go to standard error, in every mode.

| `--output` | |
|---|---|
| `text` | For people; it may change |
| `json` | One document: the controller's answer, or the whole list with `next` or `next_after` where it goes on |
| `ndjson` | One line per item, as it arrives. For long lists and logs |

A list ends at `--limit`, or at 10,000 items with `--all`; `--after CURSOR` continues it. `log show --output json` also stops at 16 MiB, while `text` and `ndjson` print the whole log.

In the two JSON modes an error is one line of `sentinel.error/1`: `code`, `message`, `retryable` and sometimes `details`. A `code` that begins with `client_` comes from the program itself, any other from the [controller](api.md).

## Exit codes

| Status | Meaning |
|---|---|
| 0 | Done; for `wait`, the run passed, was skipped, or only [allowed failures](pipeline-schema.md#allowed-failures) kept it from passing |
| 1 | The controller refused or failed in a way not listed here |
| 2 | Wrong usage or configuration |
| 3 | Not signed in, or not allowed |
| 4 | Not found |
| 5 | Conflict: something changed in between, or exists already |
| 6 | The controller is busy or cannot be reached, or the outcome of a change is unknown: look before you repeat it |
| 7 | `wait`: the time is over |
| 8 | `wait`: the run ended without passing |

What is safe to repeat is tried three times before status 6, with the pause the controller asks for. `wait` and `log show --follow` go on trying. If the reader of a pipe leaves, as in `… | head -1`, the status is 0.

## Host administration

`sentinel admin` works on the machine the controller is on, for root and the service account. A running controller carries the command out itself; without one the command works on the data directory ([configuration](configuration.md#host-local-administration)). `--data-dir` is `/var/lib/sentinel` unless stated. Secrets are read from standard input and never from the command line. What the interface does better has no command here.

| Command | For |
|---|---|
| `bootstrap`, `tenant create`, `pool create`, `token issue\|list\|revoke`, `worker enroll` | From nothing to the first run without a browser ([onboarding](onboarding.md)) |
| `source …`, `schedule set\|disable\|show`, `intake list` | Repositories that are not on GitHub ([sources](sources.md#commands)), their [schedules](schedules.md), and what became of a push ([intake](intake.md)) |
| `github add\|list\|remove` | A [GitHub App](github-app.md) that exists already |
| `settings show\|set\|reset` | The deployment's [settings](configuration.md#settings) |
| `status`, `recover`, `mfa disable`, `session …`, `identity …`, `account …`, `worker revoke` | Getting back in, and shutting somebody out ([local authentication](accounts.md#sign-in), [step-up](accounts.md#confirm-it-is-you)) |
| `invite …`, `policy …`, `oauth-client …` | Who may come in, and with which client ([admission](accounts.md#who-may-come-in), [OAuth](api.md#oauth)) |
| `backup create\|list\|verify`, `objects verify`, `upgrade check`, `diagnostics` | Looking after the data ([backup](operate.md#back-up), [upgrades](upgrades.md), [monitoring](operate.md#metrics)) |
| `storage usage\|clean\|call-off` | What takes the disk, and [deleting logs or artifacts](operate.md#storage) before their time |
| `pool bound`, `source bound` | [How much of a machine](tenancy.md#what-one-repository-may-hold) one repository may hold |
| `worker others-have-root` | Whether [other people have root](workers.md#a-machine-where-others-have-root) on a machine |
| `windows show\|set-key\|activate\|remove-key` | The product key for [Windows images](windows-jobs.md#activate-an-image), and their activation |
| `updates show\|mode\|check\|now\|workers` | [New releases](upgrades.md#updates-from-github) of Sentinel. `sudo sentinel server update` installs one without the controller |
| `restore`, `key rotate\|reseal` | Only while the controller is stopped ([backup](operate.md#back-up), [sealed storage](operate.md#the-key)) |

A refused command exits 2 and says why; `backup create` and the checks also exit 2 when they found something wrong.

## `sentinel api`

`sentinel api me|run|status|runs|cancel|rerun|logs|workers|queue|drain|undrain` are the plainest forms of these commands, for a fixed credential in `--token-file` or `SENTINEL_TOKEN` ([API](api.md#basics)).
