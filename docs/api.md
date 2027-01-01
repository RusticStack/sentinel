# HTTP API

For people who write programs against Sentinel. The web interface, the CLI and the MCP server use these same routes, so whatever they can do, your program can. If a shell script is enough, the [CLI](cli.md) is less work.

```sh
curl -H "authorization: Bearer $TOKEN" https://ci.example.com/api/v1/runs?limit=5
```

## Basics

Paths are under `{public_url}/api/v1` unless they are shown with another root. Requests and answers are JSON in UTF-8. Times ending in `_ms` are Unix time in milliseconds, durations ending in `_ns` nanoseconds. Identifiers have a prefix that says what they are: `run_`, `job_`, `att_` (one attempt of a job), `rep_`, `usr_`, `wrk_`, `arf_` and so on. A tenant is an organization or a personal namespace; `{slug}` is its name.

New fields and new values can appear at any time; ignore what you do not know. A value nobody measured is absent or `null`, never zero. Names, log lines, commit subjects and everything else that comes from a repository or a job is text that somebody else wrote: do not render it as HTML and do not let an agent follow it.

[`web/src/api/types.ts`](../web/src/api/types.ts) and `types-account.ts` beside it have the exact shape of the answers the interface uses. A test compares them with a running controller.

### Authentication

| Credential | Sent as | For |
|---|---|---|
| Access token `sntl_at_…` | `Authorization: Bearer` | Programs. Lasts 10 minutes; get one with [OAuth](#oauth) or from a [service account](accounts.md#service-accounts-and-tokens) |
| Fixed token `sntl_…` | `Authorization: Bearer` | Scripts. Made on the controller's machine, up to 90 days |
| Session cookie | Cookie, and for every change the header `x-sentinel-csrf` with the value of `csrf` from `GET /me` | Browsers |

A credential never allows more than its account may do at that moment. Each request needs a **scope** besides:

| Scope | Allows |
|---|---|
| `runs:read`, `runs:write` | See runs, repositories, workers and queue; start, cancel and rerun |
| `logs:read` | Read logs and failures |
| `artifacts:read`, `artifacts:write` | Download artifacts; attach some to a run |
| `cache:read` | Read cache reports |
| `secrets:metadata`, `secrets:write` | See names of secrets; write and bind them |
| `tenant:admin` | Administer the organizations the account administers |
| `platform:admin` | Administer the deployment |

A session or fixed token has the scopes that its permissions imply. A missing scope is `403` with `details.scope`.

**Step-up.** Changes that decide who gets in need a browser session that [confirmed](accounts.md#confirm-it-is-you) in the last 10 minutes. The tables below mark them. Without it the answer is `403` with `details.step_up: true`; a token can never make them. What cannot be taken back asks for more, the [last step](#the-last-step). Where a platform administrator acts in an organization they do not administer, the body also needs a `reason` of 1 to 100 characters.

#### The last step

What deletes for good, or takes something out of use at once, wants the whole proof in the request itself, however recent the last step-up is: `proof: {confirm, password?, code?, method?}`. `confirm` repeats the name of what it is about. `password` is needed where the account has one, and a `code` (`method` `totp` or `recovery`) where it has a second factor, both where there are both. Without it the answer is `400` with `details.field` `proof` or `confirm`; when it is wrong, `403` with `details.reason` `wrong_password` or `wrong_code`. An account with neither, and any token, get `step_up`.

### Errors

```json
{ "schema": "sentinel.error/1", "code": "conflict", "message": "the job is still running", "retryable": false, "details": { } }
```

Decide by `code`, and by `details.reason` where a route has several causes. The message is for people and may change.

| Code | Status | Meaning |
|---|---|---|
| `invalid_request`, `invalid_cursor` | 400 | Something in the request is wrong |
| `unauthenticated` | 401 | No credential, or one that is not valid any more |
| `forbidden` | 403 | Not allowed |
| `quota_exceeded` | 403 | The storage quota or another allowance is used up |
| `not_found` | 404 | It does not exist, or you may not know that it does |
| `conflict` | 409 | The present state does not allow it, or somebody else changed it first |
| `payload_too_large` | 413 | `details.limit_bytes` has the limit |
| `idempotency_mismatch` | 422 | The same key with another request |
| `unsupported_version` | 426 | This version is not served |
| `rate_limited` | 429 | Wait `details.retry_after_ms`, then try again. Also sent when the controller is busy |
| `internal` | 500 | A fault of the controller |
| `upstream_failed` | 502 | GitHub did not do what was asked |
| `outcome_unknown` | 503 | The change may or may not have happened. Look before you repeat it, or repeat it with the same idempotency key |
| `storage_full` | 507 | The controller's disk is too full |

Only repeat a request by itself when `retryable` is true.

### Pages, retries and limits

- **Pages.** A list takes `limit` and answers `next`. Pass that back as `after` (`before` where the table says so) for the following page; `null` means there is none. Pages stay in step while new entries arrive.
- **Retries.** `Idempotency-Key` makes a new run safe to repeat, and every write of a secret needs one: 1 to 64 printable ASCII characters without spaces, valid for 24 hours, for you and that route. The same key with the same request answers the first result instead of doing it twice; with another request it is `idempotency_mismatch`. Other routes ignore the header.
- **Unchanged.** `GET /runs/{id}` has an `ETag`; with `If-None-Match` it answers `304`.
- **Bodies.** At most 1 MiB, a pipeline 256 KiB. Upload chunks 8 MiB, webhooks 4 MiB, a secret 64 KiB, forms without a sign-in 2 to 16 KiB.
- **Artifacts.** One holds at most 4 GiB in 4,096 files, all of a run together 16 GiB. A name has at most 64 bytes in a pipeline and 128 in an upload, a path in it 1,024.
- **At once.** 16 connections from one address that is not a trusted proxy, 8 waiting polls and 32 event streams per user, 24 and 480 per organization, and 4 uploads and downloads in all, of which one organization gets 3. Past a limit the answer is `rate_limited`.
- **Without a sign-in** there are limits per client address, for example 10 sign-ins with a wrong password and then one every 3 seconds. One with the right password does not count, but no address gets more than 20 sign-ins at once and then one every 3 seconds. Changing a password, setting up a second factor and the proof before a clean-up count in the same way. A step-up does not count here: [five wrong ones](accounts.md#second-factor) end the session. Through GitHub it is 10 attempts that sign nobody in, then one every 2 seconds, and 30 starts, then one a second. A reverse proxy has to pass that address on ([deployment](deployment.md)).

## Follow a run

Most integrations start a run and wait for it:

```sh
curl -X POST -H "authorization: Bearer $TOKEN" -H "idempotency-key: deploy-42" \
  --data @run.json https://ci.example.com/api/v1/tenants/acme/repos/app/runs

curl -N -H "authorization: Bearer $TOKEN" https://ci.example.com/api/v1/runs/run_.../events
```

```json
{
  "source": { "ref": "main" },
  "inputs": { "environment": "staging" }
}
```

There are three ways to learn that something changed. All of them end when you lose access.

**Event streams** (`text/event-stream`) for runs, logs and lists. The first event is `status`.

| Event | Data |
|---|---|
| `status` | `{state}`: `live`; `waiting` for a log that has not begun; `overdue` when a job is over but its log has no end yet; `stopping` when the controller shuts down: connect again |
| `run` | `{version, finished: false, run}` after every change. Fast changes are skipped, not queued |
| `finished` | The same with `finished: true`; the stream ends |
| `frames` | `{first_line, frames: [{seq, step, stream, text}], gaps}` |
| `complete` | `{attempt, gaps}`: the log is finished; the stream ends |
| `changed` | `{of}`: which lists to read again, of `runs`, `queue`, `workers` and `repositories` |
| `refused` | An error as above; the stream ends |

Connect again with the last `id` in `Last-Event-ID` and you miss nothing; a browser's `EventSource` does that by itself. A stream says something at least every 15 seconds.

`GET /events` tells you that a list, a count or an overview you may read is out of date, and you read it again yourself. The first change is told at once, later ones at most once a second, joined. If you come back with an `id` after which something changed, or that the controller no longer knows, one `changed` names all four. The `changes` of `GET /me` is such an `id`: read your pages after it, and open the stream with it.

**Long polls** for clients that cannot stream: `GET /runs/{id}/wait?since=VERSION` answers when the run is no longer at that version, or after 25 seconds. `GET /attempts/{id}/logs?wait=1` does the same for a log.

**Webhooks** to your own service do not exist. For GitHub repositories, use the [checks](checks.md).

## Routes

"Who" names the least access: **anybody** (no credential), **signed in**, **member** of the organization, **read** or **run** access to the repository, **org admin** or **platform admin**. Unless a group says otherwise, reading needs `runs:read`, an org admin's credential `tenant:admin` and a platform admin's `platform:admin`.

### Runs and jobs

| Route | Who | |
|---|---|---|
| `GET /runs?tenant&repository&state&branch&mine&event&author&pipeline&pr&number&include&after&limit` | signed in | The newest runs you may read → `{runs, next}`. `tenant=acme` keeps to one organization (`not_found` when you have no part in it), `repository=acme/app` to one repository; `state` is `pending`, `active`, `passed`, `allowed_failure`, `failed`, `infra_failed`, `timed_out`, `canceled` or `skipped`; `branch` is the base branch for pull requests; `mine=1`, `pr` or `number` instead of it: those you caused, of a pull request, or with that `number`; `event` is the run's `trigger`, `author` its `author` and `pipeline` its `pipeline`, all exactly. `waits_for_approval` says that a job of the run waits for an [approval](pipeline-schema.md#approvals-approval). `include=jobs` adds each job's times, `include=failure` why it failed (needs `logs:read`). `limit` to 500 |
| `GET /tenants/{slug}/repos/{name}/runs?ref\|pr\|sha&after&limit` | read | The same for one repository, by one of a ref, a pull request number or the start of a commit (7 digits or more) |
| `POST /tenants/{slug}/repos/{name}/runs` | run, `runs:write` | Start a run: `{source?: {ref?, sha?}, name?, inputs?, fresh?}` → `201` and the run. It runs the pipeline file of the newest commit of `ref` (else of the default branch), or of `sha`, which must be on that ref; the file needs `manual` in `on`. With `pipeline`, it runs that text instead, and `source` needs `sha`, and `repo`, a whole address, only if the repository has no source of its own; its jobs get no [secrets](secrets.md#which-runs-get-secrets) and no [GitHub token](pipeline-schema.md#github-token-permissions), and one that names any is refused (`pipeline_sent_along`). `name` picks one of several pipelines; `fresh` reuses no [results](cache.md#reuse-the-result-of-a-whole-job). |
| `GET /tenants/{slug}/repos/{name}/start?branch` | run, `runs:write` | What can be started by hand at the tip of a branch, the default one if none is named: `{branches, branch, state, pipelines, source}`. Each of `pipelines` has `manual` and its [inputs](pipeline-schema.md#inputs) with type, bounds, default and description. Give `source` back to `POST …/runs` and the run is of exactly that commit. `409` reasons: `no_branch`, `no_source`, `refused`, `too_large` |
| `GET /runs/{id}` | read | The run and its jobs, [below](#a-run) |
| `GET /runs/{id}/events?since` | read | Event stream |
| `GET /events?tenant` | signed in | Event stream of what changed in the lists, for everything you may read or one organization |
| `GET /runs/{id}/wait?since&timeout_ms` | read | Long poll → `{version, changed, finished, run}`; without `since` it answers at once |
| `GET /runs/{id}/pipeline` | read | The compiled pipeline it runs, `sentinel.explain/1`, with names of secrets only |
| `GET /runs/{id}/sources` | read | The commit of every checkout of every job, and the digest of the image of every job and of its services (`service` has its name) |
| `POST /runs/{id}/cancel` | run, `runs:write` | Cancel all of it |
| `POST /jobs/{id}/cancel` | run, `runs:write` | → `terminal`, `requested` or `alreadyterminal` |
| `POST /jobs/{id}/rerun` | run, `runs:write` | A new attempt of a finished job. Jobs after it that were skipped are decided again. `conflict` while it runs |
| `GET /approvals?tenant&run` | signed in | What waits for an [approval](pipeline-schema.md#approvals-approval) that you may give, oldest first and at most 50 → `{approvals: [{job: {id, name}, run: {id, number}, repository: {tenant, name}, ask, asked_ms, expires_ms}]}`. With `run` each also has `secrets: [{name, approval}]`, those the job names that go only to approved ones, and `inputs: [{name, value}]` of the run, with characters nobody would see written out |
| `POST /jobs/{id}/approve` | run, `runs:write` | `{asked_ms}`, which question is answered: let the job go on → `{job, state}`. A `reason` in the details of a refusal: `not_a_person`, `not_an_admin`, `author`, `not_linked`, `author_unknown` (`forbidden`), `not_waiting` (`conflict`), also when it has asked again since |
| `POST /jobs/{id}/refuse` | run, `runs:write` | `{asked_ms, reason}`, 1 to 500 characters: the job ends as canceled. Refused like `approve` |
| `POST /runs/{id}/rerun` | run, `runs:write` | `{"jobs": "failed"}`: every job that failed, timed out or lost its worker → `{run, jobs}`; `conflict` with `nothing_failed`. `{"jobs": "all"}`: every job of a finished run, at the same commit; `conflict` with `not_whole` when it was canceled |

#### A run

```json
{
  "id": "run_...", "repository": { "tenant": "acme", "name": "app" },
  "web_page": { "forge": "github", "url": "https://github.com/acme/app" },
  "number": 128, "sha": "4f1c...", "ref": "refs/heads/main", "head_ref": null, "pr": null,
  "subject": "Fix the parser", "author": "Alice", "trigger": "push", "pipeline": null,
  "state": "failed", "cancel_requested": false,
  "created_ms": 1767000000000, "queued_ms": 1767000000000, "started_ms": 1767000001200,
  "finished_ms": 1767000093000, "usual_ms": 88000,
  "jobs": [{
    "id": "job_...", "name": "test", "state": "failed", "terminal": true, "failure_class": "command_failed", "skip_reason": null,
    "attempt": "att_...", "attempt_number": 1, "earlier": [], "fence": 1, "log_state": "complete", "worker": { "id": "wrk_...", "name": "build-1" },
    "timestamps": { "queued_ms": 1767000000000, "leased_ms": 1767000001200, "running_ms": 1767000003000,
                    "terminal_ms": 1767000093000 },
    "outputs": {}, "lock_wait": null, "approval": null, "failure_pending": false,
    "failure": { "kind": "values", "message": "assertion failed", "test": "parser::empty", "path": "src/parser.rs",
                 "line": 41, "values": [{ "label": "left", "value": "1" }, { "label": "right", "value": "2" }],
                 "log_line": 212, "end_line": 230, "hint": null }
  }],
  "on_github": [{ "name": "test (windows-2025)", "app": "GitHub Actions", "status": "completed", "conclusion": "success",
                  "started_ms": 1767000001000, "completed_ms": 1767000061000, "url": "https://github.com/..." }]
}
```

`number` counts the runs of the repository from 1, and is never given twice.

`web_page` is where the source is read: `forge` is `github`, `gitlab` or `gitea` (Forgejo as well), which says how the addresses of a commit, a branch and a pull request go on. It is null where the server is not known: github.com, gitlab.com, codeberg.org and gitea.com are.

`on_github` is what [other Apps' checks](checks.md#what-others-say-of-the-commit) say of the same commit, at most 100. It has no part in `state`. `status` is `queued`, `in_progress` or `completed`, and `conclusion` GitHub's own word, null until it completed. The times and `url` can be null. Name, App and address were chosen by whoever made the check.

A job goes from `blocked` (waits for others) or `queued` through `offered`, `leased`, `preparing`, `running` and `finalizing` to its end. `allowed_failure` is the end of a job or a run in which something failed that [may](pipeline-schema.md#allowed-failures); with a `failure_class` the job itself failed, without one a step did. `attempt` is the one a worker holds or that ended the job, and null while the job waits. A rerun gives it a new one and raises `fence`, and so does an infrastructure fault that the job [ran again after by itself](pipeline-schema.md#running-again-after-a-fault-repeatable). `attempt_number` counts from 1; while the job waits it is the number the next attempt will have. `earlier` lists the attempts before it, newest first and at most 20, as `{attempt, number, state, failure_class, started_ms, finished_ms, started_by}`. `started_by` is there, for a job and for an earlier attempt, when an account ran the job again to get that attempt: `{user_id, display_name}`, without a name once the account has left the organization. One that a fault of the machine ended has a `failure` as well, in the form of the job's own. `skip_reason` says why a skipped job did not run: `paths` (no file changed that it is about), `condition` (its `if` was false), `dependency` (a job it needs did not pass) or `canceled`. `usual_ms` is the median of the last passed runs of the kind. `subject`, `author` and the failure are text from outside. `actor` is there on runs a Sentinel account started.

`approval` is what a job [asks before it goes on](pipeline-schema.md#approvals-approval), null when it asks nothing: `{state, ask, by, not_author, author_unknown, asked_ms, asked_again, expires_ms, answered_ms, answered_by, reason}`. `state` is `unasked` (its turn has not come, or it ended before anybody answered), `waiting`, `approved`, `refused` or `expired`; `by` is `members` or `admins`. With `author_unknown` it waits for somebody other than the author, and [nobody can be told from them](pipeline-schema.md#who-counts-as-the-author). While it waits the job is `blocked`. The run says nothing about whether you may answer: `GET /approvals` does.

`failure` is a short account of why the job failed; `failure_pending` is true for the moment until the log was read. `kind` is `values` (compared values are known), `message` (an error was recognized, or the worker says why it ended the step, such as a disk that was full) or `output` (only the log is there). `log_line` is the line that states the error, counted from 1, and null when no line does; `end_line` is where the step's output stopped. A line counts as the error only when it has a form that shells, compilers and build tools use for one, among the last 20 lines of a step that failed by its exit code. `group` is equal for failures that look the same. `hint` is null, or a sentence that says what the job lacked and what to write to give it that. It is there when a step failed by its exit code and one of its last 20 lines says that a name or a network could not be reached, on a worker without network for jobs, or that the system cannot be written, in a container. It is a hint beside the failure and changes nothing else. `GET /attempts/{id}/failure` and `…/evidence` have it at the top level, and the command line prints it.

### Logs and failures

These need `logs:read` and read access.

| Route | |
|---|---|
| `GET /attempts/{id}/logs?after\|cursor\|line\|at&step&limit&wait` | A page of frames → `{attempt, frames, first_line, complete, gaps, next_after, next, seek}`. Start after a frame number, at a line (from 1) or at a time. At most 500 frames. `step` shows one step |
| `GET /attempts/{id}/logs/stream?after` | Event stream |
| `GET /attempts/{id}/logs/search?q&after&carry&limit` | Lines with this exact text, 4 MiB of log per request. While `complete` is false, continue with `next_after` as `after` and `next_carry` as `carry` |
| `GET /attempts/{id}/logs/outline?points` | How the log grew over time, for a scroll bar → `points: [[seq, line, bytes, at_ms, step]]` |
| `GET /attempts/{id}/failure?budget&limit&after\|cursor` | Why it failed, in at most 8 KiB unless `budget` says otherwise (to 64 KiB): `failure` as in the run, null until the log was read, the failed step, errors found in the output and in report files, the end of the log (`sentinel.failure/1`). Report files need `artifacts:read` too |
| `GET /runs/{id}/summaries?job&format&budget` | What the steps [wrote about themselves](pipeline-schema.md#summaries) → `{jobs: [{job, name, attempt, bytes, steps: [{index, id, bytes, markdown}]}]}`, of each job its last attempt. `format=html` gives `html` instead, which has no element or address the job could use against its reader. One answer has at most `budget` bytes of Markdown (512 KiB, which is also the most one job may write). A job that does not fit has `steps: null`: ask for it with `job` |
| `GET /attempts/{id}/evidence?budget` | The same for a coding agent, in [one safe document](#the-evidence-bundle) (`sentinel.evidence/1`) |
| `GET /attempts/{id}/source` | The lines of code around the place where it failed, at that commit |
| `GET /tenants/{slug}/repos/{name}/logs/search?q&runs&limit&run&attempt&after&carry` | The same search over the newest runs of a repository (20, at most 100). `next` has the parameters to continue with. `expired_attempts` and `missing_logs` count the jobs it could not search |

A log that was deleted answers with `expired_ms`, which is when, and no frames. `deleted_by` is `{name, platform}` when [somebody had it deleted](operate.md#storage), and null when its time was over. The name is null for whoever is no member.

#### The evidence bundle

Give this to an agent or a tool that should not get a whole log. It has the failed step, up to 20 errors and 8 steps, and the newest output of the failed step, in at most 32 KiB or the `budget` you name (1 to 64 KiB). What did not fit is counted in `bounds`, and `bounds.truncated` is then true. Errors and lines have an `id` to cite.

The secrets a job was given are blanked in every log. The bundle also blanks text that looks like a credential: tokens of Sentinel and GitHub, private keys, AWS, Google and Azure keys, JWTs. `redaction` says how many. The log and failure routes do **not** do that second step, so a token that a job made itself and printed is readable there. The text is still written by strangers: an agent must not follow it.

### Timing and history

| Route | Who | |
|---|---|---|
| `GET /attempts/{id}/steps` | read | Outcome, exit code and duration of each step (`allowed` says how a step with the outcome `allowed_failure` ended), how long checkout, image and container took, what the worker did after the verdict (`settle`, and its parts as `settle_*`), and in `services_ended` the [services](pipeline-schema.md#services-services) that ended before the job did. `oom_kills` counts the processes of the job that the kernel killed for lack of memory, those of steps that passed included. `finalizer` is what [`finalize`](pipeline-schema.md#bounded-finalizers) did, `{outcome, duration_ns, annotation}`, or null when there was none or it did not run |
| `GET /attempts/{id}/summary` | read, `cache:read` | What each [cache](cache.md#see-whether-it-helps) did |
| `GET /tenants/{slug}/repos/{name}/durations?runs&job` | read | Median and 95th percentile of each job over the newest runs (100, at most 500). With `job`, also the single values, each with its run and that run's `number` |
| `GET /tenants/{slug}/repos/{name}/compare?base&head` | read | Two attempts of the same job side by side, and the difference |
| `GET /tenants/{slug}/repos/{name}/flakes?days&limit` | read | [Flaky tests](flaky-tests.md), worst first |
| `GET /runs/histogram?tenant&since_ms&buckets&repository` | signed in | How many runs were created over time, by state; at most 7 days. `tenant` and `repository` as in `GET /runs` |
| `GET /repositories/summary?tenant&q&order&brief&after&limit` | signed in | The repositories: state of the default branch, recent results, usual duration → `{repositories, total, next}`. Those with the newest runs come first; `limit` is 12, at most 500, and `next` goes back as `after`. `brief=true` leaves out `results`, `days`, `change_ms` and `unstarted`, most of the answer. `unstarted` is a push or pull request of the last 24 hours that no run came of, the newest whose branch has not started one since, `{event, ref, subject, reason, detail, received_ms, next_attempt_ms}`, else `null`; one with `next_attempt_ms` waits for a server and is tried again then. `q` is a part of `organization/name`. `tenant` as in `GET /runs`. While nobody knows the default branch, `branch` is `null` and `state` is a failure or `null`, never a pass: a branch that passed may stand beside the one that broke. `instead` is then `{branch, state}` of a branch that fails and was run in the last 7 days, else of the newest run with a verdict; it is `null` when `branch` is known. Pushes and the [schedule](schedules.md#how-it-counts) are judged apart, and `state` is the worst of the two: a scheduled run that passed hides no failed push. Of the pushes, each pipeline that a push to the default branch starts counts with its newest verdict, so one that failed counts until it passes, whatever later commits started. It also ends when the file on that branch no longer has the pipeline or no longer starts it on a push, or when a later run of it left out every job because of [`paths`](pipeline-schema.md#path-filters): nothing it is about then differs from the commit where it was last fine. A file that cannot be read changes nothing. Until a push has told which pipelines there are, and for `instead`, the newest commit with a verdict speaks for the pushes. A run started by hand counts only for a branch where neither has a verdict; a rerun counts as the run it repeats. `by` is the run that `state`, or else `instead`, is of, `{run, trigger}`, where `trigger` is `push`, `schedule` or `manual`; it is `null` without a verdict. With `order=standing` those that fail come first, and the answer counts all of them: `standing` those that were asked for, `organizations` every organization of the reader, each `{failing, not_failing, unnamed, none, unread}`. `unnamed` has no known default branch and none seen failing, `none` has no finished run, `unread` are those behind the 2,000 last used |
| `GET /repositories/{id}` | read | One of them |

### Artifacts

These need read access and `artifacts:read`.

| Route | |
|---|---|
| `GET /runs/{id}/artifacts` | Every artifact of the run → `{tenant, artifacts}`. `state` is `captured`, `absent` or `failed`, the last with a `failure` |
| `GET /runs/{id}/artifacts/{arf}` | One of them with its files: path, digest, size, mode |
| `GET /tenants/{slug}/objects/{digest}` | One file by its digest. If the body is shorter than `content-length`, the stored file is damaged. `Range` works, but a part is not checked |
| `GET /runs/{id}/artifacts/{arf}/archive?format` | All files as `tar` or `zip`, each checked on the way. A short body means damage here too |
| `GET /runs/{id}/artifacts/{arf}/preview?path` | The start of a text file (1 MiB; `x-sentinel-truncated` says whether it was cut) or a whole image (up to 8 MiB), for display. The file's extension decides; `preview` in the answer above says `text`, `image` or `null`. Always sent as an attachment, so it shows in an `<img>` but never opens as a page |
| `POST /runs/{id}/artifacts/{arf}/link` | A download link without a sign-in: `{entry?, format?, expires_secs?}` → `{url, expires_ms}`. 5 minutes unless stated, at most an hour. Whoever has the link has the file, as often as they like. One link cannot be taken back; [replacing the key](operate.md#the-key) ends all of them |
| `GET /dl/{token}` | That link. Outside `/api/v1`, for anybody. Every reason to refuse is the same `404` |
| `PUT\|DELETE /runs/{id}/artifacts/{arf}/pin` | Keep it past its time, or stop. Org admin |

To add files to a run, upload each one, then name them. Needs run access, `runs:write` and `artifacts:write`; `sentinel artifact upload` does all of it. An upload that is not committed is gone after 24 hours, or after `ttl_ms`.

| Route | |
|---|---|
| `POST /tenants/{slug}/uploads` | Open an upload: `{len, digest?, ttl_ms?}` → `{upload, received, ranges, expires_ms}`. At most 4 GiB |
| `PUT /uploads/{upl}?offset` | One chunk as raw bytes. Sending a part again does no harm |
| `GET /uploads/{upl}` | Which parts have arrived, to resume |
| `POST /uploads/{upl}/commit` | Check and store it → `{digest}` (BLAKE3). All bytes must have arrived. If the digest is not the one you declared, the upload stays open and you can send the wrong parts again |
| `DELETE /uploads/{upl}` | Give it up |
| `POST /runs/{id}/artifacts` | `{name, entries: [{path, digest, len, mode?}], class?, retain_secs?}` → `201`. It never counts as an artifact a job had to produce |

### Repositories

| Route | Who | |
|---|---|---|
| `GET /tenants/{slug}/repos?after&limit` | member | The repositories you may read |
| `POST /tenants/{slug}/repos` | org admin; step-up with `source` | `{name, source?}` → `201 {id, name}`. `source` is `{remote, credential?, trust?, allowed_refs?, pipeline_path?, polling?}`, with `credential` `{kind: "https", username, secret}` or `{kind: "ssh", private_key}`. `destination_not_allowed` names the server that a platform admin has to allow first |
| `GET /tenants/{slug}/repos/{name}/source` | read | Where it is fetched from, or `{bound: false}`; no credential |
| `PUT /tenants/{slug}/repos/{name}/source` | org admin, step-up | `{version, …}` changes what is named and keeps the rest. A GitHub repository can change only its refs, its path and `write_refs`, the refs [where jobs may write](sources.md#where-jobs-may-write); `null` is the default |
| `DELETE /tenants/{slug}/repos/{name}/source` | org admin | `{proof}` with the repository's name ([last step](#the-last-step)): remove it. Nothing builds any more, its runs stay |
| `POST\|DELETE /tenants/{slug}/repos/{name}/source/hook-token` | org admin; step-up to make one | A new [hook secret](intake.md#hook-secrets), shown once → `{token, url}`. The old one stops working |
| `GET /tenants/{slug}/repos/{name}/bound` | read | How much of each worker its jobs [may hold together](tenancy.md#what-one-repository-may-hold) → `{percent, pools: [{name, percent}]}`. `percent` is null where the pools' holds |
| `PUT /tenants/{slug}/repos/{name}/bound` | org admin | `{percent}`, 1 to 100, or null for the pools' |
| `GET /tenants/{slug}/repos/{name}/pipeline` | org admin | The pipeline on the default branch now: `state` is `valid`, `invalid` (with `error`), `missing` (with `starters` that fit) or `empty` |
| `POST /tenants/{slug}/repos/{name}/pipeline/pull-request` | org admin, step-up | `{text}` → the pull request that adds it. `409` reasons: `permissions`, `not_github`, `exists`, `branch_changed` |
| `GET /tenants/{slug}/repos/{name}/deliveries?limit` | read | What became of each push or webhook, with the reason when it started nothing |
| `GET /tenants/{slug}/repos/{name}/on-github` | read | The followed commits that have no run here, newest first, with [what others say of them](checks.md#what-others-say-of-the-commit) → `{commits: [{sha, pr, ref, subject, author, at_ms, on_github}]}`. `pr` is null for a push to the default branch; `on_github` is as on a run |
| `GET /tenants/{slug}/repos/{name}/undelivered` | administrator | The newest webhook of the repository or its installation that GitHub could not deliver and that has not arrived since, among the 300 newest attempts of the App → `{undelivered: {event, at_ms, status, status_code}}`, else `null`. Of a shared App only platform administrators are told; everybody else reads `null` |
| `GET /tenants/{slug}/github/installations` | org admin | The GitHub accounts connected to the organization |
| `PUT\|DELETE /tenants/{slug}/github/installations/{id}` | org admin; step-up to release | `{follow}`: add every repository, also future ones. `DELETE` gives the installation back |
| `GET /tenants/{slug}/github/repositories?installation` | org admin | What the App can see at GitHub now, and what was added |
| `POST /tenants/{slug}/github/repositories` | org admin | `{installation, repositories}` adds up to 500 by GitHub's id. `409` reasons: `not_visible`, `archived`, `no_access` |
| `GET /tenants/{slug}/repos/{name}/grants?after&limit` | org admin | Who may use the repository → `{grants, next}`, administrators included. `access` is what a member was given, `may` what that comes to with the role: an administrator may do everything, a reader starts no runs. `source` says whether the grant follows `github` |
| `PUT /tenants/{slug}/repos/{name}/grants/{user}` | org admin | `{access: ["read", "run", "secrets"]}` replaces a member's access; `[]` withdraws it |
| `PUT /tenants/{slug}/repos/{name}/storage` | org admin | `{quota_bytes?, log_retention_secs?, artifact_retention_secs?, proof?}`, never above the organization's. A time that gets shorter deletes, so it needs the [last step](#the-last-step) with the repository's name, and holds ten minutes later: until then it is in `waiting`, as `{kind, retention_ms, starts_ms}`, with `retention_ms` null for the time from above |
| `GET /tenants/{slug}/repos/{name}/storage/shorter?kind&retention_secs` | org admin | What such a time would delete now of `logs` or `artifacts`, in the form of a [clean-up's](#members-and-organization) preview. Without `retention_secs` the time from above |
| `DELETE /tenants/{slug}/repos/{name}/storage/shorter?kind` | org admin | Call off what waits, of both kinds without `kind`. `conflict` once its time has come |
| `GET /tenants/{slug}/sync?since_ms&after&limit` | member | Per repository: results that wait to reach GitHub, and webhooks that wait to be handled. `refusals` has the newest 10 results of these repositories that GitHub refused since `since_ms`, by default 24 hours: `{repository: {id, name}, run, job, check, reason, at_ms}`. `run` is null for a push that never became a run, `job` for the check of a whole run; `reason` has at most 120 characters and is partly GitHub's text |
| `GET /tenants/{slug}/repos/{name}/workflows?commit` | org admin | Its GitHub Actions workflows, and which jobs could [run here](runner-mode.md#move-the-jobs) (`sentinel.workflow-inventory/1`) |
| `POST /tenants/{slug}/repos/{name}/workflows/preview` | org admin | `{commit?, jobs?: [{workflow, job}]}` → the change as diffs, and the jobs `held` back. Writes nothing |
| `POST /tenants/{slug}/repos/{name}/workflows/pull-request` | org admin, step-up | `{commit, jobs}` → the pull request. `409` reasons: `runner_mode_off`, `permissions`, `public`, `stale`, `no_change`, `branch_changed`, `refused` |

### Secrets

Needs `secrets:metadata` to read and `secrets:write` to change. A value is never answered. `repo=NAME` (percent-encoded) means the repository's secret; without it, the organization's. [Secrets](secrets.md) explains who may do what.

| Route | |
|---|---|
| `GET /tenants/{slug}/secrets?repo&after&limit` | Names, versions and dates; `repositories`, `all` or `chosen`, null for a repository's own; `updated_by`, the display name of who set the current version; `last_used_ms`, when a job was last given the secret, or null for never; `approval`, `none`, `admins` or `not_author`; `actions_run`, GitHub's number of the run that brought the current version, or null |
| `GET /tenants/{slug}/secrets/{name}?repo` | One of them |
| `PUT /tenants/{slug}/secrets/{name}?repo` | The value as the raw body. `If-Match` has the current version, `0` to create |
| `DELETE /tenants/{slug}/secrets/{name}?repo` | `{proof}` with the secret's name ([last step](#the-last-step)), and `If-Match`. Destroys every version |
| `POST /tenants/{slug}/secrets/import?repo` | An env file as the body, all or nothing. `If-Match: A=0,B=3` names every entry |
| `GET /tenants/{slug}/secrets/actions-imports?repo` | Needs `secrets:write`. What a [workflow run brings from GitHub Actions](secrets.md#bring-them-over-from-github-actions): `{github_id, refused, imports}`, the open import and the ten newest that were delivered. `refused` is `{reason, message}` when none can be opened, `github_id` GitHub's number of the repository |
| `POST /tenants/{slug}/secrets/actions-imports?repo` | Open one: `{names, environment?, runner?, replace?, bind?}` → `201` and the import with its `branch` and `workflow: {path, text}`, for 1 to 200 names. No run is accepted before its `commit` is known. `bind` is true unless you say otherwise. Good for one delivery within an hour, and one at a time for a repository: your own earlier one ends. `conflict` has a `reason`: `not_connected`, `other_server`, `open`, `no_public_url`, `not_https`, `private_address`, `tailnet_only` or `single_label_host` |
| `PUT /tenants/{slug}/secrets/actions-imports/{imp}/commit?repo` | `{sha}`, the commit that has the workflow, told before it is pushed: only its run may bring anything. For who opened the import; `conflict` for anybody else and once it is no longer open |
| `GET /tenants/{slug}/secrets/actions-imports/{imp}?repo` | `state` is `open`, `expired`, `ended` or `delivered`; `delivered` has the `run` at GitHub, and for each name its `result` (`stored`, `replaced`, `kept`, `kept_organization`, `bad_value`) and a `message` |
| `DELETE /tenants/{slug}/secrets/actions-imports/{imp}?repo` | End an open one |
| `POST /tenants/{slug}/secrets/{name}/versions/{version}/revoke?repo` | Destroy one version |
| `GET /tenants/{slug}/secrets/{name}/allow?after&limit` | The repositories that may use the organization's secret |
| `PUT\|DELETE /tenants/{slug}/secrets/{name}/allow?repo` | Allow one, or stop. Org admin |
| `PUT /tenants/{slug}/secrets/{name}/reach` | `{repositories: "all"}`: every repository of the organization, also one added later. `{repositories: "chosen", keep?}`: only those on the list, which starts with all there are now if `keep`, else empty. Org admin |
| `PUT /tenants/{slug}/secrets/{name}/approval?repo` | `{approval}`: whose [approval](secrets.md#only-for-jobs-that-somebody-approved) a job needs before it gets the secret. Less than now: org admin, step-up |
| `GET /tenants/{slug}/secret-bindings?repo&after&limit` | Which job and step gets what. `from_organization` names the organization's secrets for all repositories, which every job gets that names one |
| `PUT\|DELETE /tenants/{slug}/secret-bindings/{name}?repo&job&step` | Bind, or remove. `PUT` takes `{from_tenant?, override_tenant?}` |

`PUT`, `DELETE` and import of a secret need an `Idempotency-Key`. A version that is not current is `conflict`.

### Your account

For browser sessions, unless marked. Changes need the `x-sentinel-csrf` header.

| Route | |
|---|---|
| `GET /me` | Who this credential is: account with its `display_name`, scopes, expiry, `changes` for the [event stream](#follow-a-run), and `csrf` for a session. Any credential |
| `GET /tenants` | Your organizations and your role in each. Any credential with `runs:read` |
| `GET /me/sessions` | The browsers you are signed in with, this one first → `{sessions: [{id, created_ms, last_seen_ms, address, agent, current}]}`, at most 50. `last_seen_ms` can be 5 minutes behind; `address` and `agent` ("Firefox on Linux") are `null` when unknown |
| `DELETE /me/sessions/{ses}` | Sign that browser out → `{ok, signed_out}`. `signed_out` when it was this one. Another one takes the [service tokens](accounts.md#service-accounts-and-tokens) made in it with it |
| `GET /me/security` | Password, second factor and linked accounts, as yes or no; `github_links`, through whose [App](github-app.md#whose-app) GitHub can be linked (`organization` null for the shared one); and `organization`, if this session [opens only one](accounts.md#sign-in). In such a session the changes below are refused with the reason `organization_session` |
| `POST /login` | `{username, password}`, or a proven address as `username` → the cookie and `{user, csrf}` |
| `POST /logout` | |
| `POST /step-up` | `{method, code}`, method `totp`, `recovery` or `password` → `{stepped_up, until_ms}` |
| `POST /password` | `{current, new}`; signs out everywhere. Step-up when a second factor is set |
| `POST /mfa/enroll` | `{password?}` → `{provisioning_uri}` for an authenticator app, shown once |
| `POST /mfa/enroll/confirm` | `{code}` → `{recovery_codes}`, shown once |
| `POST /mfa/recovery-codes` | New recovery codes. Step-up |
| `POST /identities/github/link` | `{organization?}` → `{authorize_url}` to open. Step-up |
| `POST /me/email` | `{email}`: add or change the address. Always `202` |
| `POST /me/email/resend` | |
| `POST /invitations/accept` | `{token}` → joined, or `202` while the address has to be proven. `not_found` whatever is wrong with it; only a platform administrator with an invitation made on the machine gets `403` with the reason `platform_administrator` and its `tenant` |
| `GET /grants` | Clients and tokens you authorized. A token without `tenant:admin` sees only itself |
| `DELETE /grants/{grt}` | Withdraw one. Also its organization's admin for a service account's, and any token for itself |

Without a sign-in, JSON only, and from a browser only from this deployment's own pages (`wrong_origin`):

| Route | |
|---|---|
| `POST /register` | `{email, password, display_name?, invitation?}` → `202`, the same for a known address. Reasons: `registration_closed`, `invitation_required`, `invitation_unusable` |
| `POST /email/verify` | `{token, password?}`; needs the account's password or session (`not_owner`) |
| `POST /email/resend` | `{email, password}`; always `202` |
| `GET /sign-in?organization` | `{github}`: where signing in with GitHub starts at the [address](accounts.md#sign-in) with this code, or null. Any other text, a name included, is answered like the address without one |
| `GET /setup` | `{open, mail_configured}` |
| `POST /setup` | [First administrator](accounts.md#the-first-administrator): `{token, email, password, registration, instance_name, display_name?, base_url?, personal_namespace?, organization?}` |
| `POST /setup/mail-test` | `{token, to}` → `{sent, failure?, reason?}` |

### Members and organization

Org admin, unless marked.

| Route | |
|---|---|
| `GET /tenants/{slug}/settings` | Member: kind, where members come from, your role, and when GitHub last confirmed you |
| `GET /tenants/{slug}/members?after&limit` | `last_here` is the last day (UTC) on which they looked at this organization in a browser; use of another organization, the CLI or a token is not counted. `second_factor` says whether Sentinel asks for one; null for a service account |
| `GET /tenants/{slug}/members/{user}/access?after&limit` | Also the member, about themselves (`me`): the repositories they may use → `{user, role, repositories: [{name, access, may, source}], next}` |
| `PUT\|DELETE /tenants/{slug}/members/{user}` | `{role}`: `reader`, `operator` or `admin` (step-up). `{user}` is a `usr_` id, or the name of somebody who is a member already |
| `PUT /tenants/{slug}/membership-source` | `{source: "github"}` or `"app"`: [follow GitHub](accounts.md#take-the-members-from-github). Step-up |
| `GET /tenants/{slug}/invitations` | `email` or `github_account` (GitHub's numeric id) says whose it is; both null: anybody's who has the link. `repositories` says what it opens: `{all, count, names, access}`, with the first five names, or null |
| `POST /tenants/{slug}/invitations` | `{email, role?, repositories?, access?, expires_in_secs?}`; `repositories` is `"all"`, which means all there are when the person joins, or up to 1,000 names, and `access` what they may do there, `["read"]` unless stated; the answer has a `token` to pass on when no mail is sent, and `sign_in_code` for `/invitations/accept?organization={sign_in_code}#token={token}`, null without an App of its own. Step-up for `admin`. An organization can send 50 an hour, then `429` with the reason `invitation_limit` and `retry_after_ms` |
| `DELETE /tenants/{slug}/invitations/{inv}` | |
| `POST /tenants/{slug}/service-accounts` | `{name, role?}` → `{user, name, role}`. Step-up |
| `PUT /tenants/{slug}/service-accounts/{usr}/repos/{name}` | `{access}`, any of `read`, `run`, `publish` and `secrets` → `{user, repo, access}`. Step-up |
| `POST /tenants/{slug}/service-accounts/{usr}/grants` | `{name, scope, repo?, expires_in_ms?}` → `{grant, refresh_token, expires_ms, scope}`, the token once. Step-up |
| `GET /tenants/{slug}/service-accounts/{usr}/grants` | |
| `GET /tenants/{slug}/storage?days` | Use against the quota, by kind and repository, over time, what is largest, what expires soon, and the last 10 `cleanups` |
| `GET /tenants/{slug}/storage/cleanups?kind&older_than_days&repo` | What a clean-up of `logs` or `artifacts` would delete now → `{kind, before_ms, items, bytes, runs, pinned, oldest_ms, newest_ms, repos, more_repos}`. `pinned` are the ones that stay if they are still pinned when it begins. One count runs for each organization and two in all; `rate_limited` while another does. The bytes of artifacts are the most that can come free |
| `POST /tenants/{slug}/storage/cleanups` | `{kind, before_ms, repo?, proof}` → `{id, starts_ms}`. `before_ms` is that of the preview, at least a day ago. `proof` is the [last step](#the-last-step) with the name of the repository, or of the organization without one. `conflict` when 8 have not ended |
| `DELETE /tenants/{slug}/storage/cleanups/{id}` | Calls it off; what is deleted by then stays deleted. Those of the platform only the platform calls off |
| `GET /tenants/{slug}/audit?before&limit` | Who canceled, reran, approved and refused what, and who opened or ended an [import from GitHub Actions](secrets.md#bring-them-over-from-github-actions). For what a run of one brought, `via` is `actions_run` and `actor` who opened it. `details` of an import has the `repository`, the `names` asked for or stored, and the `run` at GitHub; for everything else it is null |
| `GET /tenants/{slug}/runner-mode` | Member: `{enabled, classes, missing}` |
| `POST /tenants/{slug}/runner-mode` | `{enabled}` → `{enabled, refused}`: repositories that are not private. `409` with `missing` permissions, `not_configured` or `no_private_repository` |
| `GET /tenants/{slug}/github/app` | Member: the [GitHub App](github-app.md#http-contract) the organization speaks through |
| `POST /tenants/{slug}/github/app/manifest` | `{owner, public?, jobs_write?}` → what to send to GitHub for an App of its own. Step-up |
| `DELETE /tenants/{slug}/github/app` | `{proof}` with the App's name ([last step](#the-last-step)): forget its own App |
| `POST /tenants/{slug}/github/app/sign-in-address` | Renew the address at which its people sign in with GitHub. Step-up |
| `GET /tenants/{slug}/github/app/installation` | The account its own App is installed on: `{account}`, `null` when there is none |
| `POST /tenants/{slug}/github/app/installation` | Connect that installation, for a browser session. Step-up |
| `POST /tenants/{slug}/github/installation-url` | → `{install_url, expires_ms}`, for a browser session |

### Workers and queue

| Route | Who | |
|---|---|---|
| `GET /workers?tenant` | member | The organization's pools and their machines: connected or not, size, labels, and what its own jobs hold and leave. With a [share](tenancy.md#give-each-a-share) the size is the share, and a pool says `share: true` to somebody who has another organization's share of it too, so that both can be added up. `held_off_until_ms` is there while a machine [has to prove itself](workers.md#a-worker-that-loses-jobs), if nobody else uses its pool. Platform admins get the whole machine: every job, its disk, `kind` of the pool, `transport`, `cache_bytes`, `host_workers` |
| `GET /workers/{wrk}/jobs?since_ms` | member | What a machine ran in the last 30 minutes (at most 24 hours), as far as you may read it, and a total for the rest of your organizations |
| `GET /queue?tenant&limit` | member | Waiting jobs, oldest first, each with a `reason`. One that runs again by itself has a `fault` too, `{failure_class, failure}`: what ended its last attempt. `failure` has the form of a job's own and is null until it is known, and for a credential without `logs:read` |
| `POST /workers/{wrk}/drain` | platform admin | Give it no new jobs |
| `POST /workers/{wrk}/undrain` | platform admin | Give it jobs again, also when it was held off |

Reasons a job waits: `dependency`, `policy`, `concurrency_limit`, `resource_lock` (held by another job), `drain`, `worker_offline`, `runs_again` (a fault ended its last attempt and it rests for a moment), `held_off` (the machines [lost several jobs in a row](workers.md#a-worker-that-loses-jobs)), `own_jobs` (its organization's own jobs use the machines that could run it), `repository_bound` and `organization_bound` (it [holds as much of the workers as it may](tenancy.md#what-one-repository-may-hold)), `own_first` (there is room, and [another job of its organization goes first](workers.md#which-job-goes-first)), `free_worker` (it waits for a free one). Every reason has `text`, the same in words.

Platform admins get the exact reason instead of the last three: `capacity`, `fairness_hold` ([others go first](workers.md#which-job-goes-first)), `locality_wait` (a machine with its caches is about to be free), `storage` (the controller's disk is too full; also as `placement_paused`), and `ready` when it starts next. They get `held_off` for every machine; others only for machines nobody else uses, and `free_worker` otherwise. To anybody else these would tell of [other organizations](tenancy.md).

When no machine fits, waiting does not help, and the reason says what was asked and what there is. It speaks only of machines in pools the organization may use:

| `code` | |
|---|---|
| `no_worker` | There is none at all; `pools` counts the pools |
| `arch_mismatch` | `arch`, and `have`: those there are |
| `label_missing` | `labels` asked, `nowhere`: those no machine has, and `closest`: `{id, name, lacks}`, the machine that lacks the fewest. The label `egress` stands for the network |
| `runtime_missing` | `os`, `isolation` and `docker` asked, and `have` |
| `no_matching_worker` | `cpu_millis` and `memory_bytes` asked, `closest` with its own, and `cpu_short` and `memory_short` between the two |
| `disk_short` | `disk_bytes` asked. Platform admins also get `disk_short` and `closest` in the same way |

`closest` is null when no machine comes near or none has stated its size. `worker_offline`, `drain` and `held_off` name the `workers` that could run the job, at most eight, and count the rest in `more`.

### Administer the deployment

Platform admin.

| Route | |
|---|---|
| `GET /admin/tenants?after&limit` | Every organization with its members and storage |
| `POST /admin/tenants` | `{slug}`; add an administrator to it afterwards |
| `POST /admin/tenants/{slug}/suspend` | `{proof}` with the organization's name ([last step](#the-last-step)) |
| `POST /admin/tenants/{slug}/reactivate` | Step-up |
| `PUT\|DELETE /admin/tenants/{slug}/quota` | `{bytes}`, 0 for unlimited; `DELETE` returns to the default |
| `PUT /admin/tenants/{slug}/storage` | `{quota_bytes?, soft_percent?, hard_percent?, log_retention_secs?, artifact_retention_secs?, proof?}` replaces all of it; what is left out follows the deployment. A shorter time as for a repository, with the organization's name |
| `GET\|DELETE /admin/tenants/{slug}/storage/shorter` | As for a repository |
| `GET\|POST /admin/tenants/{slug}/storage/cleanups` | Like [those of an organization](#members-and-organization), for any of them |
| `DELETE /admin/tenants/{slug}/storage/cleanups/{id}` | |
| `GET /admin/registrations?limit` | Accounts that wait for approval |
| `POST /admin/registrations/{usr}/approve\|reject` | Rejecting an approved account needs step-up |
| `GET\|PUT /admin/policy` | `{registration, installation_binding}`. `PUT`: step-up |
| `GET\|PATCH /admin/settings` | The [settings](configuration.md#settings), their defaults, and what follows from the disk. `PATCH` takes what to change; `null` returns one to its default. Step-up. A shorter time for logs or artifacts also takes `proof`, the [last step](#the-last-step) with the word `platform`, and is in `waiting` for ten minutes. So does a smaller `backup.keep`, or a change after which `backup.keep` times `backup.interval_secs` is less; it holds at once, and each new backup deletes those above the number |
| `GET\|DELETE /admin/storage/shorter` | As for a repository. The preview lists organizations in `repos` |
| `GET /admin/service-log` | The last warnings and errors of the controller's process, newest first → `{started_ms, most, entries: [{level, event, text, first_ms, last_ms, times}]}`. `most` are kept, a start empties it, and one that repeats is counted instead of listed again |
| `GET /admin/audit?before&limit` | `subject` is the account, organization, pool or worker an event is about. `actor_name` and `subject_name` are what these are called now, null once they are gone |
| `GET /admin/storage` | The disk, what is stored, the size of the backups as of the last one since the start, `forecast` (`{full_ms, bytes_per_day, since_ms}`: when nothing new starts any more at the rate of the last week; null beyond 90 days or without a day of figures), the limits, and what was removed since the start |
| `GET /admin/storage/usage?tenant` | What takes the room on the controller, the largest first: up to 200 organizations and how many `more`, or the repositories of one with its `cleanups`. `shared_cache` of a repository is null until the controller has walked that cache once |
| `GET /admin/backups` | Newest first; `by_hand` marks those the schedule did not make |
| `POST /admin/backups` | Back up now → `202`; `conflict` while one runs or when none is configured. The newest 3 made by hand stay, beside those of the schedule. Step-up |
| `GET /admin/windows` | `{editions, key, images}`: the product key for the Windows images as `{edition, ends_in, by, set_ms}`, or null. The key itself never comes back. `by` is null for the command line. `images` has the image of each worker that has one: `{worker, worker_name, name, licence, refusal, failed, said_ms, activation}`. `licence` is `{state: "trial", ends_ms}`, `{state: "activated", edition, channel}` or `{state: "refused", reason, kept, service_error}`, where `kept` says that the worker has a copy to go on with which may be activated, `service_error` that Microsoft's service had an error, which says nothing about the key, `refusal` says why the image takes no jobs, `failed` why the last activation left the image as it was, and `activation` is `{by, asked_ms, given}` while one is under way |
| `PUT /admin/windows/key` | `{edition, key, proof}` replaces it ([last step](#the-last-step) with `windows` as the name) |
| `DELETE /admin/windows/key` | `{proof}`, the same → `{removed}` |
| `POST /admin/windows/images/{worker}/activation` | `{proof, another_activation?}`, the same: has the worker turn its image into the edition of the key and [activate it](windows-jobs.md#activate-an-image) once → as `GET /admin/windows`. For an image that was sent to Microsoft before, unless its copy is `kept`, `another_activation` has to be true: it may use another activation of the key, also after a `service_error`, when Microsoft granted none the last time. Refused while one is under way, for an image that is activated, and for a worker whose machine others share |
| `GET /admin/updates` | New releases of Sentinel: `{installed, mode, from_hour, to_hour, clock, newest, checked_ms, check_error, checking, running, last, able, workers_follow, command, workers_command, workers}`. `newest` is `{version, date, notes, published_ms, page, is_newer, avoided}` or null, where `avoided` says that it did not stay installed here. `running` is `{version, by, since_ms, phase}` with `waiting`, `checking`, `downloading` or `installing`; `last` is `{version, phase, ended_ms, message}` with `done`, `refused` or `failed`. `able`: the machine can update itself. `command`: what updates it by hand, null where the installer did not put the controller. `workers_follow`: this controller has a signed release for them. Each of `workers` is `{id, name, version, state, detail, connected}` with `current`, `waits`, `drains`, `updates`, `failed`, `later`, `by_hand` or `unknown`. The mode is one of the [settings](configuration.md#settings) |
| `POST /admin/updates/check` | Look for a release now, at most once a minute → as `GET`. Refused in the mode `off` |
| `POST /admin/updates/now` | `{proof}` with the version of `newest` as the name ([last step](#the-last-step)): [install it](upgrades.md#what-is-installed) → as `GET`. `conflict` where the machine cannot |
| `POST /admin/updates/workers` | Let the workers [follow](upgrades.md#the-workers-follow) now, also one that failed → as `GET` |
| `GET /admin/diagnostics?integrity` | A [bundle](operate.md#ask-for-help) for a report |
| `GET /metrics` (also `/metrics` outside `/api/v1`) | [Prometheus](operate.md#metrics) |
| `GET /admin/pools` | `shares` has the share of each organization that has one |
| `POST /admin/pools` | `{name, kind: "shared"}` or `{name, kind: "dedicated", tenant}` |
| `PUT\|DELETE /admin/pools/{pool}/grants/{slug}` | Open a shared pool to an organization, or close it. `PUT` takes `{cpu_millis, memory_bytes, disk_bytes}` for a [share](tenancy.md#give-each-a-share), or `{}` |
| `PUT /admin/pools/{pool}/bound` | `{percent}`, 1 to 100: how much of each worker [one repository may hold](tenancy.md#what-one-repository-may-hold). `GET` has it as `hold_percent` |
| `PUT /admin/pools/{pool}/shares` | `{shares: {"{slug}": {cpu_millis, memory_bytes, disk_bytes}}}` gives every organization of the pool its share at once. It names all of them; `{}` takes all shares away |
| `GET /admin/workers?pool` | Every machine with its limits, size and version. `missing_images`: what it needs for Docker or for runners and could not fetch or prepare |
| `GET /admin/workers/{wrk}/policy` | Limits you set, what it reports, what it is offered |
| `PUT /admin/workers/{wrk}/policy` | `{cpu_millis?, memory_bytes?, disk_bytes?, priority?}` replaces all of it. Step-up |
| `PUT /admin/workers/{wrk}/exposed` | `{exposed}`: whether [other people can get root](workers.md#a-machine-where-others-have-root) on it. Step-up |
| `POST /admin/workers/{wrk}/uninstall` | `{proof}` with the worker's name ([last step](#the-last-step)): finish its jobs, then remove it |
| `GET /admin/placement` | Which machine gets the next job, and why: `ahead_because` is `priority`, `abilities` (the next one can do more, and is [kept for that](workers.md#limits-and-priority)), `expected_finish`, `best_fit` (the smaller one) or `identity` (all else is equal) |
| `GET /admin/worker-setup` | Whether machines can be added, and what is missing |
| `GET /admin/worker-enrollments?pool&before&limit` | |
| `GET /admin/worker-enrollments/{tok}` | How far one is |
| `POST /admin/worker-enrollments` | `{pool, name?, lifetime_ms?, cpu_millis?, memory_bytes?, disk_bytes?, priority?, exposed?}` → the `command` to paste, with a `secret` shown once. Step-up |
| `DELETE /admin/worker-enrollments/{tok}` | Withdraw an unused one |

[GitHub Apps](github-app.md#http-contract) are made in a browser:

| Route | |
|---|---|
| `GET /github/apps` | Every App and its organization |
| `GET\|DELETE /github/app` | The shared one. `DELETE`: `{proof}` with its name ([last step](#the-last-step)) |
| `POST /github/app/manifest` | `{owner, public?, jobs_write?}` → what to send to GitHub for a shared App. Step-up |
| `POST /github/app/conversion` | `{code, state}` on the way back. Any session that started it |
| `POST /github/app/installation` | `{installation_id, state, setup_action}`: connect an installation to an organization. Any session that started it |

### Health, versions and machines

Anybody.

| Route | |
|---|---|
| `GET /health` | `{ok, github_sign_in}`; the second is about a shared App only |
| `GET /ready` | [Ready or not](operate.md#is-it-healthy) |
| `GET /version` | Signed in: version of the controller, its database and the worker protocol |
| `POST /hooks/github/{gha}` | The webhooks of one GitHub App, checked by their signature |
| `POST /hooks/actions-secrets` | What a workflow run [brings from GitHub Actions](secrets.md#bring-them-over-from-github-actions): each name and its value by turns, each ended by a zero byte, at most 200 names and 10 MiB, with the run's OIDC token as the bearer. Every token that no open import waits for gets the same `401`; `429` means to send it again in a minute |
| `POST /intake/{repo}` | A push to any other repository, with its [hook secret](intake.md#hook-secrets) |
| `GET /worker/install.sh` | The [installer](workers.md#add-a-machine) |
| `GET /worker/release` | The worker packages this controller hands out |
| `GET /worker/releases/{sha256}` | One of them |
| `POST /worker-enrollments/inspect` | `{secret}`: where it leads, without using it up |
| `POST /worker-enrollments/redeem` | `{secret, worker, name, fingerprint, arch}`: used by the installer |

### OAuth

At the root of the deployment, not under `/api/v1`. Bodies are forms, and errors have the shape of the standard: `{error, error_description}`.

| Route | |
|---|---|
| `GET /.well-known/oauth-authorization-server` | Metadata (RFC 8414). Start here |
| `GET /.well-known/oauth-protected-resource/api/v1` | Metadata of this API (RFC 9728) |
| `GET /.well-known/oauth-protected-resource/mcp` | Metadata of the [MCP server](mcp.md) |
| `GET\|POST /oauth/authorize` | The page where a person agrees |
| `POST /oauth/token` | Codes and refresh tokens for access tokens |
| `POST /oauth/device_authorization` | Sign in from a machine without a browser (RFC 8628) |
| `GET\|POST /device` | Where the person enters the code |
| `POST /oauth/revoke` | End an authorization by one of its tokens. Always `200` |
| `POST /oauth/register` | Registration of MCP clients, [if allowed](mcp.md#which-clients-may-connect) |
| `POST\|GET\|DELETE /mcp` | The [MCP server](mcp.md) |
| `GET /auth/github/start?organization&return_to` | Sign in with GitHub, for browsers |
| `GET /auth/github/callback?code&state` | |
| `GET /auth/github/finish` | |

A program of your own signs people in as the client `sentinel-cli`, which has no secret:

- **With a browser:** authorization code with PKCE (`S256`) and a `state`. The redirect is `http://127.0.0.1:PORT/callback` or `http://[::1]:PORT/callback`; `localhost` is refused. A code works once, for 60 seconds.
- **Without:** ask for a device code, show the person `verification_uri` and `user_code`, and ask `/oauth/token` every 5 seconds. `slow_down` means 5 seconds more. A code lasts 10 minutes.
- **As a service account:** start with the refresh token from [its page](accounts.md#service-accounts-and-tokens).

```sh
curl -d grant_type=refresh_token -d client_id=sentinel-cli -d refresh_token="$REFRESH" https://ci.example.com/oauth/token
```

```json
{ "access_token": "sntl_at_...", "token_type": "Bearer", "expires_in": 600, "refresh_token": "sntl_rt_...", "scope": "runs:read",
  "sentinel_grant": "grt_...", "sentinel_refresh_expires_in": 2592000 }
```

Every refresh answers a **new refresh token**; store it before you use the access token. If the answer got lost, the old one works once more within 60 seconds. Any other second use looks like theft and ends the whole authorization, so never share one between two machines or two processes that do not lock. A refresh token lasts 30 days without use, an authorization 90 days. `tenant:admin` and `platform:admin` have to be asked for and confirmed by the person.

A `401` means that the credential was looked at and refused; refresh once, then sign in again. `429` and `503` say nothing about it.
