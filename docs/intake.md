# Events: from a push to a run

A run starts when a repository changes, when a [schedule](schedules.md) comes due, or when a person starts one. This page covers the first: how Sentinel hears of a change, what it does with it, and how to find out why nothing ran.

Every event is stored before it is acknowledged. Sentinel then reads the pipeline file at exactly the commit the event names and creates one run for each pipeline that wants the event. The repository's deliveries, on its page or with `GET /tenants/{slug}/repos/{name}/deliveries`, show what became of each one.

| Source | How it arrives | Pull requests | Secrets |
|---|---|---|---|
| [GitHub App](github-app.md) | Signed webhook | yes | yes |
| [Git hook](#the-git-hook) on your own server | `POST /api/v1/intake/{repo}` with the repository's hook secret | no | yes |
| [Polling](#ref-polling) | Sentinel asks the server | no | yes |

An event delivered twice makes one run.

## Pull requests

A pull request runs when it is opened, reopened, gets new commits or gets another base branch. Sentinel builds the merge of its head into the base branch, as GitHub made it, and reads the pipeline from that merge. The base branch decides whether a pipeline's filter matches.

GitHub makes that merge only when somebody asks for the pull request, so Sentinel asks, which needs the App's permission `pull_requests: read`. Two things can keep the pull request from being tested:

- `merge_unavailable`: GitHub says that there is a conflict. Resolve it and push.
- `merge_unanswered`: GitHub did not say within about 15 minutes whether the pull request can be merged, or did not let Sentinel ask. A rate limit can make it longer. The detail has GitHub's last answer, if it refused or failed. *Re-run* on the check looks again, and so does a push or closing and reopening the pull request.

A pull request from a fork never runs (`fork_pr`). To test it, somebody with write access looks through it, pushes its branch to this repository and opens a pull request from there.

A pull request that takes `pull_request` out of `on:`, while the pipeline of its base branch has it, is not run (`pull_request_dropped`). If you want that change, somebody who may merge without the check has to do it.

In all these cases the [check](checks.md#what-is-published) on GitHub says "Not tested" and does not satisfy a branch rule that requires it.

## Deletions

A deleted branch or tag starts the pipelines that declare `delete` in `on:`. Sentinel reads them from the default branch as it is then and builds its newest commit, never the one the deleted ref had. The run has the secrets and permissions of the default branch, publishes no checks, and finds the deleted name in `event.deleted_ref`.

**Do not check out `event.previous_sha` in a job that has secrets or a token that may write.** After a deletion it is the last commit of the deleted ref, which nobody has to have reviewed, while the job has what the default branch may have. Whoever can push a branch could put a script there, delete the branch and have it run. Use the name and the commit as text only. If a job must look at the old files, give it no `secrets`, no `permissions` with `write`, no `registry_auth` and no `cache` that other jobs use.

It ends as `ref_deleted`, without a run, when no pipeline there wants it or when the source does not allow the deleted ref or the default branch. Finding that out costs one read of the default branch for each deletion.

- What a job deletes with its token starts nothing (`own_token`).
- The branch of an [import of secrets](secrets.md#bring-them-over-from-github-actions), `sentinel-import-` and 16 digits, starts nothing when it goes.
- When polling finds the deletion, nobody can say who did it, so a pipeline with `contents: write` is refused (`pusher_unknown`).
- GitHub sends no event when more than three tags are deleted at once.
- Branches of a fork are never seen: the App hears of its own repositories only.

## Merge groups

To run for a GitHub merge queue, the pipeline declares `merge_group` in `on:`, and the App needs one more permission and event ([GitHub App](github-app.md#permissions-and-events)). Without them GitHub sends nothing for a queued group.

The run builds the commit GitHub made for the group and publishes the same [checks](checks.md#check-identity-for-merge-groups) as a pull request. The base branch decides whether the pipeline matches and whether the source allows it. One group makes one run, and when GitHub discards the group its run is cancelled. A pull request that is queued again gets a new group, and so a new run. If its pipeline wants no merge groups, the group gets a neutral check, so the queue is not left waiting.

## Runner mode jobs

`workflow_job` events do not start a run. In [runner mode](runner-mode.md) each one records a waiting GitHub job, which gets a runner. Such a delivery ends as `runner_job`, or with one of these reasons and no check:

| Reason | Meaning |
|---|---|
| `runner_mode_off` | The tenant has not turned runner mode on |
| `runner_permissions` | The installation lacks a [permission](github-app.md#runner-mode-permissions) |
| `runner_no_installation` | The repository has no live installation |
| `runner_public_repository` | The repository is not private |
| `runner_class_unavailable` | The deployment does not serve this [class](configuration.md#runner-classes) |
| `runner_labels_conflict` | The job's labels name two classes |

A job without a Sentinel label is ignored and not stored.

## The Git hook

For a repository on your own Git server, install the example hook. It needs `sh` and `curl`.

```sh
install -m 0755 examples/hooks/post-receive /srv/git/app.git/hooks/post-receive
install -m 0600 examples/hooks/sentinel-hook.env.example /srv/git/app.git/hooks/sentinel-hook.env
```

Put the address and the secret into `sentinel-hook.env`; the comments there explain each setting. A push never waits for a run. If the controller cannot be reached, the events stay in a spool on the Git server, and the next push or a timer sends them, oldest first:

```sh
/srv/git/app.git/hooks/post-receive --flush
```

Events the controller refuses for good move to `failed/` in the spool. When the spool is full, new events are refused with a message to the person who pushes.

Other forges can call the same route from their own webhooks, through something that translates them:

```http
POST /api/v1/intake/rep_...
Authorization: Bearer sentinel_hook_...

{"delivery_id": "8f3e...", "ref": "refs/heads/main", "old_sha": "aaaa...", "new_sha": "bbbb..."}
```

`old_sha` is all zeros for a new ref, `new_sha` for a deleted one. The answer is `202`. Repeating a `delivery_id` with the same content is harmless and answers `"duplicate": true`; with other content it is a `409`. On `429` or `408`, send it again later. The body is at most 64 KiB.

### Hook secrets

Make one on the repository's page, or with `sentinel admin source hook-token`. It is shown once, and a new one replaces the old at once. Removing the repository's source removes it too.

Keep it on the server. Whoever has it can start a run for any commit the repository has, under any allowed ref, with the repository's [secrets](secrets.md#which-runs-get-secrets): Sentinel does not ask the Git server whether the push really happened. Send it over TLS.

## Ref polling

Where no hook can be installed, Sentinel can ask the Git server which branches and tags moved. Turn it on for a repository on its page, with an interval between 10 seconds and 24 hours and the refs to watch.

- The first look only records where everything stands. After that, each new, moved or deleted ref is an event like any other.
- A push that is overtaken by another before the next look is never seen.
- A server that lists more than 4,096 refs is refused.
- After a failure the interval doubles, up to 15 minutes, until a look succeeds. The repository's source shows the last error.

Changing the refs or the source starts again with a first look.

## The default branch

A repository's one state is that of its default branch. GitHub names that branch with every event. Any other Git server is asked for its HEAD: with every schedule, every deletion, every look at the repository's pipeline or branches, and else once a day, when a hook or polling brought something. Polling also asks when the branch is no longer there.

While the branch is not known, because HEAD is detached or the server has not answered yet, the repository is never shown as passed. The interface names a branch that fails and ran within the last 7 days, else the newest run that ended, with its branch.

## Resolution

Deliveries are handled oldest first, eight at a time, at most two of one tenant and one of a repository, so a slow Git server delays only its own tenant.

**Order.** Events can arrive late or out of order. A push whose commit is already contained in what last ran for that branch is `superseded` and does not run, so an old push never cancels the run of a newer one. A force-push back to an older commit runs when it starts from the commit that ran last. If a push neither follows nor is contained in what ran last, Sentinel asks where the branch stands now: a commit that is no longer on it is `superseded`, and so is the deletion of a branch or tag that exists again. A push that arrives a minute or more after it was made is a `duplicate` if somebody started its commit on that ref by hand in between, whichever of its pipelines that was.

**Faults.** When a Git server or GitHub does not answer, the delivery is tried again with growing pauses, eight times, and then fails as `resolution_attempts`. For an image registry that does not answer or limits requests it waits up to 6 hours ([images](pipeline-schema.md#images)); a schedule does too, until its next occurrence takes over. `detail` says what it waits for, `next_attempt_ms` when it is looked at again.

**Several pipelines.** Each [named pipeline](pipeline-schema.md#named-pipelines) that wants the event gets its own run. If some cannot run, the others do; the delivery is dispatched with the reason `pipelines_refused` and each of those that were refused has a failed check.

### What a job does with its token

GitHub sends a webhook for what a job does with its [GitHub token](pipeline-schema.md#github-token-permissions), as for a person's push. So that a job cannot start itself for ever, a push, tag or pull request made with a token of the repository's App starts no run **on a ref where jobs may write**: the reason is `own_token`, and no check is published. On every other ref it runs as usual, but that run gets no token that writes, so the chain ends there.

With the default refs this means: a commit or tag that a job pushes to the default branch runs nothing, and a pull request that a job opens is tested. Publish from the job that makes the tag, not from a pipeline that waits for it. The rule goes by the App's bot account, so it holds for all tokens of the App and for nobody else's.

Where jobs of pull requests may write, it also holds for a pull request that a job gives another base branch: nothing runs again, and the checks on its head stay the ones for the old base until somebody pushes to it.

A push that [polling](#ref-polling) found names no author. If one of its jobs has `contents: write` on such a ref, Sentinel asks GitHub who pushed. For tags GitHub does not say, so the pipeline is refused as `pusher_unknown`.

### Why did nothing run?

A delivery is `dispatched`, `ignored` (understood, nothing to do) or `failed`. Its `detail` has the words for the author, such as the compile error with its line.

| Reason | What to do |
|---|---|
| `no_pipeline` | There is no pipeline file at that commit. [Add one](sources.md#the-first-pipeline) |
| `pipeline_invalid` | The file does not compile; the detail says where |
| `no_trigger` | No pipeline's `on:` names this event or branch |
| `image_unresolved` | An image is not in its registry, or the registry gave no answer for 6 hours ([images](pipeline-schema.md#images)) |
| `artifact_class_unknown` | The pipeline names an artifact class the deployment does not have |
| `app_permission` | A job declares a permission the GitHub App does not have; the detail says how to [grant it](github-app.md#let-jobs-write) |
| `own_token` | A job did this with its token ([loops](#what-a-job-does-with-its-token)) |
| `pusher_unknown` | Polling found a tag or a deletion, and a job has `contents: write`. Let GitHub send its events to the controller, or start the run by hand |
| `fork_pr`, `merge_unavailable`, `merge_unanswered`, `pull_request_dropped` | See [pull requests](#pull-requests) |
| `pr_closed` | A pull request was closed. Nothing runs, and its results no longer count for [the checks of its commit](checks.md#several-runs-of-one-commit) |
| `duplicate`, `superseded` | This push, or a newer one that contains it, already ran |
| `merge_group_duplicate`, `merge_group_merged`, `merge_group_destroyed` | The group already has a run, or is gone |
| `merge_group_repository`, `merge_group_terms` | The group does not belong to this repository, or its details are missing |
| `ref_deleted` | The branch or tag was deleted, and no pipeline on the default branch declares `delete` for it |
| `ref_not_allowed` | The source does not allow this ref |
| `binding_revoked`, `access_removed` | The repository was removed here, or GitHub no longer gives access to it |
| `destination_refused` | The deployment no longer approves this Git server |
| `commit_not_on_ref` | A force push took the commit off its branch before it was read, and the Git server gives out only what a branch or tag holds. The newer push has its own delivery |
| `source_too_large` | Reading the commit takes more than `storage.source_fetch_bytes` ([configuration](configuration.md#settings)). On an SSH server of your own, [set `AcceptEnv GIT_PROTOCOL`](sources.md#two-transports-one-authority); otherwise raise the setting |
| `source_unavailable` | The stored credential cannot be used: enter it again |
| `tenant_suspended` | A platform administrator suspended the tenant |
| `no_forge_association`, `pr_metadata` | A pull request arrived for a repository that was not added from GitHub, or without its details |
| `resolution_attempts` | A server was unreachable too long, or the controller's disk was too full for 6 hours. Push again, or start the run by hand |

While a delivery is being retried its reason is the fault, for example `source_unreachable`, `github_unavailable`, `registry_unreachable`, `merge_pending` or `storage_full`, when the controller's disk is too full to read a repository.

## Bounds and retention

A repository may have 1,024 unfinished deliveries; further events are answered `429`. Finished ones that made no run are deleted after 7 days. Receipts of GitHub's other events are kept at least 30 days, because a repeated one must not act twice.

On the controller's machine, `sentinel admin intake list --repo rep_... [--state failed]` lists a repository's newest deliveries.
