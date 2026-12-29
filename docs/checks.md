# GitHub checks

Runs of a repository added from GitHub report to the commit and the pull request as checks. This page says which checks appear, what they mean, and what happens when GitHub cannot be reached. Runs never wait for GitHub.

## What is published

| Check | Name | Appears |
|---|---|---|
| The whole run | `sentinel / ci` | For every push, tag, pull request or merge group that runs |
| One job | `sentinel / <job>` | From the creation of the run until the job ends |
| An event that could not run | `sentinel / ci` | When the pipeline wants it, or might have, but nothing ran |

What a push started has `(push)` in its name, such as `sentinel (push) / ci` and `sentinel (push) / <job>`, and what a tag started `(tag)`. Pull requests and merge groups have the names of the table.

**Require `sentinel / ci`** in the rules of a branch that takes pull requests. It passes only when the run passed, or when nothing but [allowed failures](pipeline-schema.md#allowed-failures) kept it from passing. Do not require the name with `(push)` there: a push tests the branch alone, a pull request what the merge gives. Require `sentinel (push) / ci` only where the pipeline runs on `push` and not on `pull_request`.

A [named pipeline](pipeline-schema.md#named-pipelines) publishes `sentinel / <pipeline>` and `sentinel / <pipeline> / <job>` instead. Each combination of a [matrix](pipeline-schema.md#matrices) is a job with its own check, such as `sentinel / build (17)`.

These publish nothing: runs started by hand or by a [schedule](schedules.md), so that they cannot satisfy a required check; [runner mode](runner-mode.md) jobs, which GitHub reports itself; repositories without a pipeline file; and pushes that no pipeline wants, that were already built or overtaken; and merge groups that are gone.

An event that did not run gets a completed check, so a required check does not stay pending. GitHub accepts a *neutral* check where one is required, so there are three kinds:

- *Neutral* when the repository's own pipeline does not want the pull request or [merge group](#check-identity-for-merge-groups).
- *Action required*, which blocks the merge, when nothing tested the change: the pull request comes from a fork, or conflicts with its base branch, or takes `pull_request` out of the pipeline that its base branch runs for pull requests. The summary says what helps ([pull requests](intake.md#pull-requests)).
- *Failure* when something is wrong, and its summary says what: a pipeline that does not compile is shown with the line and the message.

## Several runs of one commit

GitHub shows and requires a check by its name, and several pull requests can have the same head, as can a merge group. So under the name of pull requests a check never says anything better than the worst of those that count:

- What counts is the newest event of the merge group of the commit, and of each open pull request with that head. A pull request that was closed, merged or has a new head does not. Once none has the commit any more, the last verdict stays.
- If one of them did not pass, all checks of the name say so at once. Otherwise they wait for the last of them.
- The summary names the one that decides, such as "Decided by pull request #7", and how this run ended. The page of each run in Sentinel shows its own result.
- A run that was canceled because one of another pull request took its place ([concurrency](pipeline-schema.md#concurrency)) does not count if both have the same head, base branch and base commit. Any other canceled run does.
- A pull request or merge group that could not run, such as one with an invalid pipeline or a conflict with its base branch, counts for every check of the commit. If only some pipelines of the file were refused, it counts for the checks of those.
- A pull request that takes one of several pipelines or jobs out of the file, and leaves the others, is judged by what is left. Require the check of each pipeline or job that must not go missing.
- A pull request from a fork changes nothing where the commit already has a check.
- With more than 32 open pull requests of one commit the check asks for action. Push a new commit.

Under a name with `(push)` or `(tag)` the newest run of the commit counts.

## Check identity for merge groups

A run for a merge queue publishes the same names on the commit GitHub made for the group, so one required check serves both pull requests and the queue. The pipeline has to declare `merge_group` in `on:` ([merge groups](intake.md#merge-groups)); otherwise the queue gets a neutral check and decides without a result.

## Conclusions

| Result in Sentinel | On GitHub |
|---|---|
| passed | `success` |
| allowed failure | `neutral`, with what failed in the summary |
| failed | `failure` |
| infrastructure failure | `failure`, with the cause in the summary |
| timed out | `timed_out` |
| cancelled | `cancelled` |
| skipped, because of its paths or its condition | `skipped` |
| skipped, because a job it needs did not pass or the run was canceled | `cancelled`, which does not satisfy a required check |

The check of a job that no worker can run says what is missing, such as "test is waiting: no worker has the label arm64-large". It names no worker, since a check can be public, and when a change of the workers makes the words untrue, the check says once more that the job waits, without a reason, and then nothing until the job starts. When only disk becomes free on a worker, the words stay until the job starts, which it does within seconds. The [queue](api.md#workers-and-queue) says more.

The check of a job that waits for an [approval](pipeline-schema.md#approvals-approval) says "Waiting for approval" and what the job asks, and its link leads to the answer. So does the check of the run once nothing else in it goes on. When somebody refuses or nobody answers in time, the title is "Refused" or "Not approved"; who it was and why stands only in Sentinel.

GitHub accepts a neutral check where a check is required, so an allowed failure does not hold up a merge.

The check of the run takes the worst result of its jobs: infrastructure failure, then failed, timed out, cancelled, allowed failure, passed. It is skipped only if every job was.

GitHub accepts `skipped` for a required check. A run in which no job had anything to do, for example because of its [path filters](pipeline-schema.md#path-filters), therefore does not block a pull request, and does not claim that something passed. The summary of the check says why a job did not run.

## Details link contract

A check links to its run in the web interface: `<public_url>/runs/<run>`, which opens at the job that failed, and for a job `<public_url>/runs/<run>/jobs/<job>`. GitHub keeps these links for good, so the interface has to keep serving both. A check for an event that did not run has no link.

The address is `public_url` in `server.toml`. It must be the origin of the web interface, without a path; with a path, or with no address at all, checks have no link.

## Rerequests and lifecycle reconciliation

*Re-run* on GitHub starts the run of the check again, or for a suite every run of that commit, at most 64. If another run [decides](#several-runs-of-one-commit) and this one did not fail as badly, it starts the failed jobs of that one, provided that both are of pull requests or of the same branch or tag. Otherwise nothing starts, and the summary names what decides. The run must have ended, still be the newest for its ref, and its repository must still be allowed to build it. The new attempt appears as new checks. It uses the same commit, pipeline and images; a new push is what picks up changes.

The check of a pull request that was not tested for want of a [merge](intake.md#pull-requests) has no run. *Re-run* there asks GitHub for the merge again.

Changes to the App's installation and its repositories arrive the same way. Losing access takes effect at once; gaining it is confirmed with GitHub first ([repositories](sources.md#repositories-of-a-github-installation)).

## What others say of the commit

The summary of a run shows the checks that other Apps report for the same commit under "Also on GitHub": jobs of GitHub Actions, of hosted runners, of a review tool. Each has its name, its App, how it ended, how long it took and a link. They never change the state of the run, and Sentinel's own checks are not among them. For a pull request it is the commit of its branch.

GitHub tells every App with the permission for checks when a check is created and when it completes, and nothing between, so a check without a result is "not finished", and "not known" once it began more than a day ago or GitHub gave no time for its start. It is never shown as passed. Nothing is asked of GitHub: a check whose first event did not arrive is missing. The page of a run that is still going follows them; of one that is over, load it again.

At most 100 checks of a commit are kept, and about 5,000 of a repository, where the commits heard of first go first. Checks of a commit that has no run after an hour are removed, except those of the commits below.

A repository that has had no run here shows such checks on its own page, under "On GitHub": of the 20 newest pushes to its default branch and of up to 50 open pull requests, each at its newest commit. So jobs that only GitHub can run, for macOS for instance, are seen without a pipeline. They are in no list of runs and no count, and the state of the repository does not depend on them. Only pushes and pull requests whose events arrived are there.

## When GitHub does not answer

Checks wait in the database and are sent when GitHub is back. Only the newest state of a check is sent, never an older one over it.

| GitHub's answer | What happens |
|---|---|
| No answer, or a server error | Tried again with pauses from 1 second to 5 minutes, 8 times. A final result is tried 40 times over about 7 hours, and after that once an hour for up to 7 days |
| Rate limit | That installation waits as long as GitHub asks, at most an hour at a time; others go on |
| Refused, for example a missing permission | Not repeated until the state changes. A final result refused for a permission is tried again every hour, so it appears once the permission is back |

If a request was sent but its answer was lost, Sentinel looks for the check on GitHub before it creates another.

Checks need the App's permission `checks: write` ([GitHub App](github-app.md#permissions-and-events)). What to watch is in [monitoring](operate.md#metrics).
