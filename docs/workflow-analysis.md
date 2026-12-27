# GitHub Actions workflow analysis

Sentinel reads a repository's `.github/workflows` and answers two questions: what each job uses and where it can run, and what the change to its `runs-on` label would be. With [runner mode](runner-mode.md) that label is all that has to change for a job to run on Sentinel. The analysis is [`sentinel-pipeline::workflow`](../crates/sentinel-pipeline/src/workflow); reading and writing the repository is [`sentinel-github::workflows`](../crates/sentinel-github/src/workflows.rs); the three routes are in [API](api.md#routes). They need a tenant administrator, since they spend requests to GitHub and name secrets.

Every answer is made from the files GitHub holds at a commit, never from text a caller sends, and is deterministic: no model is involved.

## The inventory

`GET /tenants/{slug}/repos/{name}/workflows` lists every `.yml` and `.yaml` file of the directory. A file that cannot be read has an `error` and the others are still listed. Each job has:

| Field | Meaning |
|---|---|
| `job`, `name`, `line` | its id, its display name and the line it starts on |
| `runs_on`, `group` | the labels and runner group as written |
| `standing` | `sentinel` (its label names a Sentinel class already), `movable`, or `blocked` |
| `to` | for a movable job: the new `label`, the `change` between the two machines when there is one, and whether it needs a `microvm` guest |
| `blocked` | `reason` and `note` |
| `runners` | every label set a matrix can give it, and where each leads |
| `delivers` | why it looks like a job that publishes or deploys |
| `uses` | `actions`, called `workflow`, `container`, `services`, `docker`, `secrets`, `environment`, `permissions` |

Only names and references are kept. An `env` or `with` value, a script or a condition is read for the `secrets.NAME` it mentions and never returned; `*` stands for a job that passes all secrets on.

### What blocks a job

| Reason | The job |
|---|---|
| `macos`, `gpu` | asks for a machine Sentinel has no class for |
| `no_class` | names a label Sentinel does not know, or a runner group. Every label of a set must be served, so `[ubuntu-24.04, private-network]` stays |
| `expression` | has a label whose value is not in the file |
| `matrix` | runs on more than one runner. `include` entries count beside the axes, and `exclude` is not subtracted |
| `docker` | needs a Docker daemon (a container, a service, a Docker action or a `docker` command) and no Linux microVM guest serves it |
| `reusable` | calls another workflow, whose own jobs name their runners |
| `not_served` | would need a class this deployment does not serve |
| `written` | writes its label as an escaped string |

A label maps to a class in one place, [`labels.rs`](../crates/sentinel-pipeline/src/workflow/labels.rs): GitHub's hosted Ubuntu and Windows labels, Blacksmith's, and Sentinel's own.

### Bounds

At most 128 files of 256 KiB each and 8 MiB together, 16 levels of nesting, 10,000 nodes a file, and 64 label sets a job. YAML anchors, aliases, tags and duplicate keys refuse the file. A key the analyzer does not read is ignored, because the change cannot touch it.

## The label change

`POST …/workflows/preview` answers the change as a unified diff. It replaces the bytes of a label, or from the first label of a list to the last, and leaves every other byte: alignment, comments, line endings and the rest of the file. The edited file is then parsed again and compared with the original; if anything but the chosen labels differs, there is no answer.

Without `jobs` the preview takes every movable job except those with a `delivers` entry, which it lists under `held`: moving a job that publishes or deploys changes which machine holds its credentials, so it moves only when it is named. The signs are an environment, a token that may write contents, packages, pages, deployments, attestations or an identity token, a `release` or `deployment` event, and an action, a command or a job name that says so. They can miss one: read the inventory before moving a release workflow.

## The pull request

`POST …/workflows/pull-request` takes the commit that was previewed and the jobs to move. It needs a [step-up](accounts.md#confirm-it-is-you), runner mode on, a private repository (runner mode serves no other), and three permissions the App is not created with ([GitHub App](github-app.md#the-runner-label-pull-request)).

- The change is one commit on `sentinel/runner-labels`, made from the default branch as it is now. The default branch is never written.
- If the default branch's workflows are not the ones previewed, the answer is `stale` and nothing is written. Other files moving on does not matter.
- The jobs named are the whole change. Running it again replaces the branch and updates the open pull request, so a job left out goes back to its old label. A job on a Sentinel label is never edited again.
- A branch whose head Sentinel did not write is refused (`branch_changed`), so a commit someone added in review is not lost: merge or delete the branch first. Each commit records its own tree in its last line, which is how it is recognised. GitHub's API cannot compare and swap a ref, so a push in the moment between that check and the update is overwritten.
- Job names do not change, so required checks keep their names.

**To take it back**, close the pull request, or press *Revert* on it after merging. Sentinel keeps no state that has to be undone.

The repository's source audit trail records `runner_labels_requested` before the first write, then `runner_labels_opened`, `_updated`, `_refused` (GitHub or the branch check declined it) or `_failed` (no answer, so look at GitHub).

## Verification

`crates/sentinel-pipeline/tests/workflow.rs` covers the labels, the matrix cases, what blocks and what delivers, every written form of a label with its diff applied by `git apply`, and damaged files. `crates/sentinel-github/tests/recorded.rs` holds the client and its test double to answers recorded from GitHub's API; `tests/workflows.rs` covers reading and proposing. `crates/sentinel-api/tests/workflows.rs` covers the routes, who may call them and every refusal.

Not verified: a pull request on the real GitHub, which needs an operator-controlled fork with the App installed.
