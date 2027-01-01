# Secrets

For people who store credentials for jobs and use them in pipelines. A secret is written once and never shown again: no page, command or API call returns its value, only its name, version and dates. To change it, set it again.

## Store one

A secret belongs to a **repository**, or to an **organization** that allows it in some of its repositories. Use the organization's Secrets page or the CLI, which takes the value from a hidden prompt, from standard input or from a file only you can read:

```sh
sentinel secret set DEPLOY_TOKEN --tenant acme --repo app
sentinel secret set SIGNING_KEY --tenant acme --repo app --file ./key.pem
sentinel secret import --tenant acme --repo app --env-file ./ci.env --preview
sentinel secret list --tenant acme --repo app
```

| | |
|---|---|
| Name | `A-Z`, `0-9` and `_`, not starting with a digit, at most 64 characters |
| Value | 4 bytes to 64 KiB. A trailing newline from a file or a pipe is part of it. As an environment variable it must be text without a NUL byte, and may have several lines, such as a key; use a file for anything binary |
| All values of one job | At most 1 MiB, 16 names |

An env file is read literally: `A="x"` stores the quotes, and nothing is expanded.

Writing needs the `secrets` access to the repository, which is granted apart from everything else ([accounts](accounts.md#roles)). Secrets of the whole organization need an administrator.

## Bring them over from GitHub Actions

GitHub shows the value of a secret to nobody, only to a workflow run. So a run brings them: Sentinel makes a workflow for it, and takes what it sends once. With [gh](https://cli.github.com), GitHub's own command:

```sh
gh auth refresh -h github.com -s workflow                                   # once: gh may then push a workflow file
sentinel secret import-actions --tenant acme --repo app                     # those of the repository and its organization
sentinel secret import-actions --tenant acme --repo app --environment production --only DEPLOY_KEY,API_TOKEN
```

The command makes one commit, tells Sentinel which one it is, and puts it on a new branch `sentinel-import-…`. The commit has no parent and nothing but the workflow, so no other workflow runs and none of your branches is touched. It follows the run, says what became of each name, and removes the run and the branch again, also when the import fails or you press Ctrl-C. What it could not remove it names, with the command for it.

Without the CLI, the repository's Secrets page has **Import from GitHub Actions**. You name the secrets there, and it shows the same workflow to be put on its branch by hand. Commit it, give the page the commit's number, and only then push it.

| | |
|---|---|
| Which secrets | All whose names gh may read, or those of `--only`, at most 200 in one import. Those of an environment need `--environment`, once for each; its rules apply, so a run may wait for a reviewer |
| One that is here already | Stays, unless you give `--replace` |
| Which jobs get them | Every job of the repository that names one, as on GitHub. `--no-bind` leaves that to you ([below](#give-it-to-a-job)) |
| Names and values | As [above](#store-one). What does not fit is named with the reason and not stored |
| Who may | Whoever may write the repository's secrets here, and may push to it and read the names of its secrets on GitHub |

- **The repository has to be connected through a [GitHub App](github-app.md)**, so that Sentinel knows which one it is at GitHub. For any other, use `sentinel secret import --env-file`.
- **GitHub's machines have to reach Sentinel** over https, at its `public_url`. If that is a private address, or if GitHub starts no jobs for the repository, for example because its budget is used up, name a runner of your own with `--runner LABEL`. One of [runner mode](runner-mode.md) will do.
- **Values do not follow.** One that is changed on GitHub later stays as it was here until you import it again, with `--replace`.
- **Large ones.** All values of one run together have to stay below about 2 MB. Bring more in parts, with `--only`.
- **Rules of an environment.** The run is one of a new branch. If the environment takes only selected branches, add the pattern `sentinel-import-*` to them for that time. If it takes only protected branches, the run cannot use it. If it has a custom protection rule, which is one of an app, GitHub fails the run at once, because it makes no deployment: turn the rule off for that time. The command looks for all three before it pushes.
- **Rules for branches.** If a ruleset or a protection rule keeps every branch from being made or deleted, except `sentinel-import-*` from it for that time. The command stops before it pushes if it sees one.
- **Workflows with `on: delete`** on the default branch would start when the import's branch is removed. The command finds them and stops before it pushes anything; `--allow-delete-workflows` goes on.

An import is good for an hour and for one run. Sentinel takes the secrets only with a token that GitHub signed for that run: of this repository and its owner, started by a push to that one branch, of the one commit it was told of, for this import. Everybody else gets the same refusal. This gives nobody a new way to the values: whoever can push a workflow to a repository could always read its secrets.

**Why the commit.** Whoever may read the branch can read what the workflow proves itself with, and whoever may push could put a commit of their own there, which sends values of their own under the name of whoever opened the import. Sentinel takes only the run of the commit that the opener named before the branch was pushed, so such a run is refused. That holds for the command and for the page. Do not push first and read the number of the commit from GitHub afterwards: it could be somebody else's.

GitHub's runner writes the variables of a step into its log and puts `***` in place of every secret. The workflow gives each secret a variable of its own, unchanged, which is the form that GitHub hides, and the command removes the run with its log.

The organization's Activity page has who opened or ended an import, which run brought it and which names were stored, and the list of secrets says which ones came from GitHub. What became of each name is kept for 90 days, and longer while a secret still has its value from that import.

## Change or delete one

A script replaces a value by storing a new version. The old one is never readable, and a job that starts from then on gets the new one:

```sh
sentinel secret rotate DEPLOY_TOKEN --tenant acme --repo app --if-version 3 --stdin < new-value
```

`--if-version` names the version it replaces, from `secret describe`; if somebody else was faster, nothing changes. Give the new value to the service first and withdraw the old one there last, once the jobs that began with it have ended.

Deleting is for people: on the Secrets page, after the name is typed in and the password given. It destroys every version. A token cannot do it, so there is no command for it; one that may write secrets can still replace the value and destroy the versions before.

## Give it to a job

Two things have to agree: a **binding**, set by somebody who may write secrets, and the pipeline, which names the secret. Only a secret [for every repository](#for-every-repository-of-the-organization) needs no binding.

```sh
sentinel secret bind DEPLOY_TOKEN --tenant acme --repo app --job deploy     # without --job, every job that names it
sentinel secret allow NPM_TOKEN --tenant acme --repo app                    # a secret of the organization first,
sentinel secret bind NPM_TOKEN --tenant acme --repo app --from-tenant       # then its binding
```

```yaml
jobs:
  deploy:
    image: ghcr.io/acme/ci@sha256:<digest>
    secrets: [DEPLOY_TOKEN, CLIENT_CERT, OCI_AUTH]
    registry_auth: OCI_AUTH                 # for pulling the job's image
    steps:
      - id: ship
        run: ./ship.sh
        secrets: [DEPLOY_TOKEN]             # environment variable
        secret_files:
          CLIENT_CERT: tls/client.pem       # /run/sentinel-secrets/tls/client.pem
```

- Only the step that names a secret gets it. Before and after such a step every other process of the job is ended, so a server started in an earlier step does not survive it. The job's [services](pipeline-schema.md#services-services) do: they keep running beside the step and share its network, so they reach whatever it listens on, `localhost` included. They see neither its files nor its environment. That is no wall between the steps of one job: an earlier step can change the files a later one runs, and in a microVM, where steps are root, the whole system. If you do not trust what runs before, such as the install scripts of packages, use the secret in a job of its own.
- `registry_auth` takes a registry login file that holds nothing but `{"auths": {...}}`. The job never sees it. The image is stored for your organization alone, and access is asked of the registry at every pull.
- A binding names a job as the pipeline declares it: one for `build` is for every job of its [matrix](pipeline-schema.md#matrices).
- The binding for a step wins over the one for its job, and that over the repository's. If a repository and its organization both have a secret of the bound name, delivery fails until the binding says which: `--override-tenant` for the repository's.
- Every attempt, a rerun included, gets the version that is current when it starts.

If a secret cannot be delivered, the job fails before its first step with `secret NAME: reason`: not set for this job, deleted, revoked, given only to approved jobs, or in the repository and the organization both. A value that breaks a rule above, such as a binary one in an environment variable, gives the same message with that rule.

### For every repository of the organization

A secret of the organization goes to chosen repositories, or to all of them. On the Secrets page, "All repositories, new ones too" gives it to every job of the organization that names it, also in a repository that is added later, and needs no binding. Whoever can change a pipeline in any of the repositories can then use it, so keep a secret that one team or one deployment needs with chosen ones. A repository that has a secret of that name of its own keeps using that. Only an administrator of the organization can switch, and the record of the secret says when it went to all and when back.

### Only for jobs that somebody approved

A pipeline can make a job wait for an [approval](pipeline-schema.md#approvals-approval), but whoever can push can take that out again. So the secret can ask for it:

```sh
sentinel secret approval DEPLOY_TOKEN admins --tenant acme --repo app       # or not-author
```

| | The job gets it when |
|---|---|
| `admins` | its `approval` is `by: admins`, and an administrator of the organization approved it |
| `not-author` | it also has `not_author: true`, so the administrator did not cause the run. In a run that no person is known to have caused, such as a schedule's, no job gets it: [start one by hand](pipeline-schema.md#who-counts-as-the-author) |

- Any other job that names the secret fails before its first step with `secret NAME: given only to …`, and the value is not read. An approval `by: members` is not enough, even when an administrator gave it.
- An approval is for one job of one run. Each job of a matrix needs its own, and a rerun asks again.
- Whoever may write the secret can ask for more. Only an administrator of the organization can ask for less, in the interface, after [confirming who they are](accounts.md#confirm-it-is-you). A token cannot. A new value keeps the rule; a secret that is deleted and set again starts without one.
- A login for `registry_auth` can have the rule when the images are named by digest: what a tag means is looked up when the run is made, before anybody could approve.

An approved job can do with the value what its file says, so look at the commit before you approve.

## Which runs get secrets

Every run whose pipeline is the file of its commit, as the Git server has it. The commit has to be on a ref the repository's source allows. The same rule decides about a [GitHub token](pipeline-schema.md#github-token-permissions) that reads; one that writes needs more.

| Run | Secrets |
|---|---|
| Push, tag, pull request from the same repository, merge queue | Yes, also when [polling](intake.md#ref-polling) found it or a [hook secret](intake.md#hook-secrets) reported it |
| Started by a schedule | Yes |
| Started by hand, for the newest commit of a ref or an older one on it | Yes, whoever starts it: the pipeline is the repository's |
| Started by hand with a pipeline that was sent along | Never: whoever starts it may have written the pipeline. It is refused at once (`pipeline_sent_along`) |

Three consequences:

- Whoever can push to a ref the repository's binding allows can write a pipeline that uses its secrets. Bind a secret to the narrowest job, protect the branch, and give what must not go out alone [only to approved jobs](#only-for-jobs-that-somebody-approved).
- Whoever may start runs can start one with secrets for any commit on an allowed ref, an old one too, and choose its [inputs](pipeline-schema.md). Treat an input like any other text from outside.
- Whoever has the hook secret can start such a run for any commit. Guard it like a deployment key.

## What protects a value, and what does not

- At rest it is encrypted with a key that is not in the database ([the key](operate.md#the-key)).
- On the worker it lies in memory-backed storage where the system has it, for the length of the step, readable to that job only. It is not in the image, in process arguments or in caches and artifacts, unless a step copies it there. The text and the variables of a step take the same way: Podman and the machine's process list do not see them.
- In logs it is replaced by `***`, also when it is split across lines or appears as JSON, base64 or percent-encoded (base64 and percent up to 16 KiB). A job output that repeats a secret fails its step.
- A program that prints a hash, half of the value or its own encoding is not caught. Code that may use a secret can also give it away.

If one leaked, replace it where it was issued, then here. `sentinel secret revoke-version NAME VERSION --tenant acme --repo app` destroys an old version; deleting the secret destroys all of them. Backups keep what they held. A deleted name can be used again, without its old bindings.

Every change and every delivery is recorded with who, which version and which job, never with the value. The list of secrets shows who set the current version and when a job last got it.
