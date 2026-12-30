# Run GitHub Actions jobs on your workers

For organizations that keep their GitHub Actions workflows and want the jobs to run on their own machines. GitHub goes on deciding what runs; Sentinel starts one fresh runner for each job whose `runs-on:` names a Sentinel label, such as `sentinel-4vcpu-ubuntu-2404`, and removes it afterwards. The workflow changes in one line per job. Logs, artifacts, secrets and `actions/cache` stay at GitHub.

> **Not proven yet.** No real GitHub job has run this way so far. It is tested with GitHub's own runner, in a container and in a microVM on x86_64, against a stand-in for GitHub. Try it on a repository you can do without first.

## Only private repositories

Anybody can open a pull request on a public repository, and GitHub does not say whether a job runs such code. Sentinel therefore serves only repositories that GitHub calls private, not public or internal ones. It asks when you switch runner mode on, for each job, and before it starts each runner. A repository that becomes public loses its waiting jobs at once; running ones finish.

In a private repository the same risk remains if its Actions settings let workflows run for pull requests from forks. Look at that setting before you switch this on.

## Set it up

1. **Choose the classes.** Add the labels you want to serve to the setting `runners.classes` ([configuration](configuration.md#runner-classes)): `sentinel-<n>vcpu-ubuntu-2404`, or with `-arm` at the end. A class reserves its number of cores and 2 GiB of memory for each, and in a microVM what [the VM takes](workers.md#limits-and-priority) as well.
2. **Prepare workers.** In `worker.toml` of each machine that should serve them:

   ```toml
   labels = ["sentinel-4vcpu-ubuntu-2404"]
   job_network = "egress"

   [runner]
   image = "ghcr.io/acme/sentinel-runner-ubuntu-2404@sha256:<digest>"
   ```

   The [runner images](runner-images.md) page says which tools an image has and how to build one. A release names the ones it published; there is none yet. The worker fetches it when it starts; `runner_image_ready` in its log says that it can take jobs.
3. **Allow it on GitHub.** The [GitHub App](github-app.md#runner-mode-permissions) needs two more permissions. If one is missing, the next step names it.
4. **Switch it on** on the organization's runner page. It is refused when none of its repositories is private, and lists the ones it will not serve.
5. **Change the workflows**, below.

Jobs with `container:`, `services:` or Docker actions need a Docker engine, which only a microVM has: add `sandbox = "microvm"` to `[runner]` and use the guest image. The worker fetches the engine's image itself; its page says when it cannot.

## Move the jobs

Change `runs-on: ubuntu-24.04` to `runs-on: sentinel-4vcpu-ubuntu-2404`. The job's name stays the same, so required checks stay valid. To go back, change the label back.

The organization's runner page does this for you: choose a repository under "Move jobs here", and Sentinel reads its workflows, says which jobs can move, shows the change and opens the pull request. A token that has `tenant:admin` can read the same:

```sh
curl -H "authorization: Bearer $TOKEN" https://ci.example.com/api/v1/tenants/acme/repos/app/workflows
curl -H "authorization: Bearer $TOKEN" -d '{}' https://ci.example.com/api/v1/tenants/acme/repos/app/workflows/preview
```

The pull request ([`POST …/workflows/pull-request`](api.md)) needs a signed-in browser with a fresh [confirmation](accounts.md#confirm-it-is-you) and [more permissions for the App](github-app.md#the-runner-label-pull-request). The change is one commit on the branch `sentinel/runner-labels` and never touches the default branch. Asking again replaces it: the jobs named then are the whole change. A branch that somebody else committed to is left alone; merge or delete it first.

| A job stays because | |
|---|---|
| `macos`, `gpu` | There is no such machine |
| `no_class` | It names a label Sentinel does not know, or a runner group |
| `not_served` | Your deployment does not serve the class it would need |
| `docker` | It needs Docker, and no worker offers a microVM |
| `expression`, `matrix` | The label is computed, or a matrix gives it different runners |
| `reusable` | It calls another workflow, whose jobs name their own runners |
| `written` | The label is written in a way Sentinel does not edit |

Jobs that seem to publish or deploy are left out of the preview until you name them, because moving them changes which machine sees their credentials. That guess can miss one, so read the list before you move a release workflow.

## What a job gets

- One runner, one job. Everything it wrote is removed with it, before the capacity is free again.
- The runner is not root and has no access to the machine. A container may use 16 GiB of disk.
- It reaches the internet, but not the worker itself, cloud metadata addresses, the controller's port for workers, or private networks its owner did not [name](workers.md#private-networks). There is no IPv6.
- The runner's registration is a credential for one job. It is never stored or logged.

GitHub gives a job to any runner with a fitting label, so use the Sentinel label alone in `runs-on:`.

## When a job does not start

| What you see | Reason |
|---|---|
| Queued at GitHub, nothing on Sentinel | Runner mode is off, the label is misspelled, or GitHub's webhooks do not arrive. The controller asks GitHub for missed jobs, so it can take some minutes |
| `runner_public_repository` | The repository is not private |
| `runner_permissions` | The App lacks a permission |
| Waits although a worker is free | No connected worker has the label, or it declines: look for `runner_image_unusable`, `runner_microvm_unavailable` or `offer_refused_low_disk` in its log |
| Waits, and other runners or jobs of its repository or organization are at work | They hold as much of the workers [as they may](tenancy.md#what-one-repository-may-hold) |
| Waits up to some minutes, and jobs of pipelines wait as well | Room is kept for [a job that has waited longer](workers.md#which-job-goes-first) |
| GitHub refuses the runner | Its version is more than 30 days behind GitHub's; use a newer image |

A runner that gets no job within two minutes is removed. A job may run for at most 6.5 hours. When a worker loses its connection, its jobs go on; when it restarts, its running jobs fail at GitHub.
