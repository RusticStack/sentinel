# Repositories

A repository in Sentinel belongs to an organization or a personal namespace. Its *source* says where the code is, which branches and tags may be built, where the pipeline file is, and how to read it. Administrators of the tenant add repositories on the Repositories page or through the [API](api.md#routes).

A repository without a source runs only what a person dispatches by hand, from a public remote ([below](#runs-without-a-source)).

## Two transports, one authority

| | GitHub | Any other Git server |
|---|---|---|
| Added from | The account's [GitHub App](github-app.md) installation | Its address: `https://host/path` or `ssh://user@host/path` |
| Credential | None to manage: a token per use, for one repository, `contents: read` | A user name and token, an SSH deploy key, or nothing |
| Events | GitHub's webhooks | A [Git hook](intake.md#the-git-hook) or [polling](intake.md#ref-polling) |
| Server approval | Not needed | A platform administrator allows the server once |

A pipeline or an event can never point a job at another address than the source's.

**Allowed refs** are names under `refs/heads/` or `refs/tags/`, or a prefix with `*` at the end (`refs/tags/v*`). They decide which events build. They do not hide commits: whoever may run a repository can run any commit its credential can read.

Give Sentinel a **read-only** credential. It is [sealed](operate.md#the-key) with `master.key`, can be replaced but never read back, and is sent to a worker only for an attempt that worker holds. It does not appear in URLs, `.git/config`, job environments or logs. An SSH source needs the server's host key lines; an HTTPS server with its own certificate authority needs that certificate.

On an SSH server you run yourself, put `AcceptEnv GIT_PROTOCOL` in `sshd_config`. Without it the server gives out only the newest commit of each branch and tag, so for an older one, or the commit of an annotated tag, Sentinel has to fetch the ref and perhaps its whole history. The controller does that up to 512 MiB (`storage.source_fetch_bytes`), and never for a commit whose ref it does not know. A commit that a force push took off its ref cannot be fetched at all then.

## Repositories of a GitHub installation

The page lists every repository GitHub shows the App. Add one, several, or all; with *all*, repositories created later are added too, except archived ones. A repository without a pipeline costs one look per push and gets no check.

An added repository keeps its name from GitHub, with a number after it if the name is taken. Every branch and tag may build, and the pipeline is `.sentinel.yml`; both can be changed. If a repository is not in the list, the owner of the GitHub account has to give the App access to it.

Sentinel follows GitHub at once after a webhook and every five minutes without one:

| On GitHub | Here |
|---|---|
| Renamed | Followed, with the new name unless you chose another or it is taken |
| Deleted, transferred, archived, or taken from the App | Stops building at once; runs, secrets and settings stay |
| Given back, unarchived, or moved to another installation of the same tenant | Builds again, as the same repository |
| Installation suspended | None of its repositories build until it is resumed |

A repository you removed stays removed, also with *all*, until you add it again; its earlier runs come back with it. Releasing an installation stops its repositories and lets another tenant bind it.

## Where jobs may write

A job that declares it gets a [GitHub token](pipeline-schema.md#github-token-permissions) that writes only in a run of a ref you allow. Without a choice of yours these are the default branch and every tag. *Change* on the repository's page names others, up to 32, in the form of *May build*, or none at all. `refs/pull/*` allows it for pull requests, for example to comment on them; then everybody who can open a branch in the repository can write with the token. Pull requests from forks never run.

## The first pipeline

The repository's page says whether the default branch has a pipeline file and whether it compiles, with the line and the message if it does not. If there is none, it offers pipelines that fit the files in the root directory, and one that fits any project. You can:

- open a pull request with it, on the branch `sentinel/first-pipeline`, if the App has [two more permissions](github-app.md#permissions-and-events);
- commit it on GitHub's page for a new file, which the link opens;
- copy the text.

Most of them download dependencies, so they ask for a worker with the label `egress`. A worker has it when its owner [allowed its jobs the network](workers.md#network-of-jobs).

Sentinel writes to a repository only in this pull request and in the [runner label change](github-app.md#the-runner-label-pull-request), each on a branch of its own and only when an administrator asks. A branch that holds someone else's commit is left alone.

## Additional checkouts

A job may check out up to eight more repositories ([pipeline](pipeline-schema.md#checkout)). It names repositories of the same tenant, never an address. Each needs a source whose allowed refs include the branch or tag asked for; otherwise nothing is fetched and the attempt fails. Someone who starts such a run by hand must be allowed to run each of them.

The branch or tag is resolved to a commit when the job first starts. The run records it, and every later attempt and rerun uses it. If the server no longer has that commit, the attempt fails instead of building another one. `GET /runs/{id}/sources` lists what each job checked out.

## Submodules and Git LFS

A job asks for them in its [checkout](pipeline-schema.md#checkout). What a `.gitmodules` says is text from a repository, so it decides little:

- An address is `https://`, `ssh://`, `user@host:path` or relative to its parent's. Any other, and one with a password or a query, fails the job. Without a credential every address is fetched over HTTPS.
- A submodule whose address is that of a repository named under `private` is fetched with the source of that repository. No credential goes to another address. Every other submodule is fetched without one, only from servers with a public address or listed as `manual_destinations`.
- At most 256 submodules, 8 levels deep. A path that leads out of the workspace, or where something else already is, fails the job.
- A submodule with `update = none` is left out.

Files in Git LFS come from the server of the source, which has to be an HTTPS one; `.lfsconfig` is not read. The source's credential goes only to that server, also when it sends the worker elsewhere for a file. Every file has to have the size and the SHA-256 its pointer names. The worker keeps the files beside the mirror of the repository, so the next job does not fetch them again. A checkout may have 20,000 of them and 16 GiB. Git in the job takes them for unchanged, with or without `git-lfs` in the image; `git update-index --no-assume-unchanged FILE` ends that for a file the job wants to commit.

All of it belongs to the 10 minutes of the checkout.

## Checkout on the worker

The worker fetches with Git into the workspace, usually through a local [mirror](architecture.md#caches) of the repository. A checkout has 10 minutes. Git uses no configuration, credential helper or SSH agent of the machine, follows no redirect, and speaks only the source's own protocol. Files and directories have the modes they have on GitHub's machines: 644, and 755 for directories and for what the repository marks as executable.

## Runs without a source

A run of a repository without a source names its own remote. The worker fetches it from inside your network, so only `https://` addresses with a public DNS name are accepted, without a user name or password; IP addresses, bare host names and names such as `*.internal` are refused. The worker checks again that the name resolves only to public addresses and connects to exactly those. This needs Git 2.37 and `getent` on the worker.

To allow an internal server, approve it in the controller's setting `source_destinations` **and** list it as `manual_destinations` in the workers' files ([configuration](configuration.md)).

## Git servers

Tenants may add repositories only from servers the deployment approves: the transport, host and port, such as `https://git.example.com:8443`. A platform administrator lists them in the setting `source_destinations` ([settings](configuration.md#settings)). When a server is no longer approved, its repositories stop building with the reason `destination_refused`.

## Commands

On the controller's machine, for a deployment without the interface. They work through the running controller.

```sh
sentinel admin source create --tenant tnt_... --name app
sentinel admin source bind   --repo rep_... --expected 0 < source.json
sentinel admin source show   --repo rep_...
sentinel admin source revoke --repo rep_... --expected 1

sentinel admin source hook-token --repo rep_... [--revoke]
sentinel admin source poll       --repo rep_... --interval 60s --refs 'refs/heads/main,refs/tags/v*'
sentinel admin source poll       --repo rep_... --disable

sentinel admin source refresh-installation --app gha_... --external-id 12345678 --expected 0
sentinel admin source bind-installation    --installation ins_... --tenant tnt_...
sentinel admin source unbind-installation  --installation ins_...
sentinel admin source remove-installation  --installation ins_...
sentinel admin source github-backing       --tenant tnt_... [--off]
```

`source.json`:

```json
{"binding": {"remote": "https://git.example:8443/team/repo.git", "allowed_refs": ["refs/heads/main"],
             "pipeline_path": ".sentinel.yml", "trust": "<certificate or host key lines>"},
 "credential": {"Https": {"username": "deploy", "secret": "..."}},
 "forge": null}
```

`--expected` is the version `show` prints, 0 for a new source; the command is refused if someone changed it meanwhile.
