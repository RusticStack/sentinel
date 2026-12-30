# GitHub App

Sentinel talks to GitHub through a GitHub App. An organization's administrator makes one for the organization from the web interface; nothing is copied by hand. Then they install it on a GitHub account and choose [repositories](sources.md#repositories-of-a-github-installation).

The App reads source code, receives events, publishes [checks](checks.md), confirms who belongs to a GitHub organization and, if you use [runner mode](runner-mode.md), registers runners. People can sign in with it too ([GitHub sign-in](accounts.md#sign-in)).

## Whose App

GitHub shows an App's name and owner to everybody who installs it, signs in through it or looks at a check. So there are two kinds:

| | An organization's own App | A shared App |
|---|---|---|
| Made by | An administrator of the organization | A platform administrator |
| Serves | That organization | Every organization that has none of its own |
| Its name and owner are seen by | That organization | **All organizations that share it** |
| Installed on | The GitHub account that owns it; on others only if it was made public | Any account |
| Sign-in | At the organization's own address | At the general address |

Share one only among organizations that may know of each other. An organization with an App of its own is told nothing about other Apps, or that there are any; a platform administrator sees all of them. Every App has its own keys, webhook address and GitHub rate limits, so one that is broken or throttled does not slow the others down.

An organization that shares an App can make one of its own at any time. What is connected through the shared App stays that way until it is [released](sources.md#repositories-of-a-github-installation) and connected through the new one.

## Before you start

| Needed | Why |
|---|---|
| `public_url` in `server.toml`: the address of the web interface, without a path | GitHub sends the browser and its webhooks there |
| `<data_dir>/master.key` (made at the first start) | The App's private key and secrets are [sealed](operate.md#the-key) with it |
| Administrator of the organization, or of the platform for a shared App, with a recent [step-up](accounts.md#confirm-it-is-you) | It speaks for the organization on GitHub |

The first App made this way is on github.com. For GitHub Enterprise Server, make the App by hand and [add it from the machine](#from-the-machine); later ones are then made there too. A deployment works with one GitHub server.

## The flow

1. **Create.** Name the GitHub organization that will own the App and confirm on GitHub's page. The App is private: it can be installed only on the account that owns it. Only if the organization's repositories are spread over several GitHub accounts, open *Repositories in more than one GitHub account* and make it public. A personal namespace can use a personal GitHub account; for an organization a private App of a personal account would be of no use.
2. GitHub sends you back. The controller fetches the App's key and secrets, seals them and puts the App in force. No restart is needed.
3. **Install.** An administrator of the organization in Sentinel follows the installation link and picks the repositories on GitHub.
4. GitHub sends the browser back, and Sentinel binds the installation to that organization, if it is on the account that was to be expected.

GitHub's page for a public App offers every account you have there, your personal one too, and whatever is connected can be opened to the organization's members. So an installation on another account than the owner of the organization's own App connects nothing: the page says where the App landed, leads to the owner's account, and connects the other one only when you choose it by name. With a shared App it asks when the account and the organization have different names. An installation that nobody wanted is removed on GitHub, in the settings of that account.

Each trip to GitHub must be finished within 10 minutes, in the session that started it, and works once.

GitHub's redirect names an installation, but anyone could type that address, so binding needs proof:

| The installation is on | Who may bind it |
|---|---|
| The account that owns the organization's own App | Any administrator of the organization: who registered the App there controls the account |
| Another personal account | The person whose linked GitHub identity is that account |
| Another organization | An active owner of that GitHub organization, and only to an organization in Sentinel, not to a personal namespace |

A platform administrator is exempt from this proof, but gives a reason and a recent step-up for an organization they do not belong to. An installation belongs to one organization at a time. Whoever tries to connect one that is taken learns only that it cannot be connected here and to ask the administrator; the platform administrator finds the reason in the audit log.

## Webhooks

Each App has its own address, `https://YOUR-HOST/api/v1/hooks/github/gha_…`, and what arrives there is checked against that App's secret only. An address of no App answers like a wrong signature. When GitHub cannot reach `public_url`, the setup page says so, with the reason:

| Reason | Meaning |
|---|---|
| `no_public_url` | `public_url` is not set; the App cannot be created |
| `not_https` | It is an `http://` address |
| `private_address` | A loopback, private or link-local address, or a name such as `*.local`, `*.internal`, `*.lan` |
| `tailnet_only` | A Tailscale name or address |
| `single_label_host` | A name without a dot |

A public name that resolves to a private address is not noticed there. The settings of a repository say so when GitHub could not deliver a webhook and it has not arrived since.

GitHub does not send a failed webhook again by itself. Every five minutes the controller reads the App's list of deliveries and asks for each `push`, `pull_request`, `merge_group` and `workflow_job` that never arrived: at once, then after 4 and 30 minutes, 2 and 8 hours. After that, or once it is 24 hours old, it is left. A controller that was down catches up on the last 24 hours when it starts; send what is older again on GitHub, or start it by hand. The log has `github_webhook_asked_again` for each, `github_webhooks_unlisted` when GitHub does not answer, and `github_webhooks_cut` when the list has more than 5,000 deliveries to look through, of which only the newest are. A webhook that arrives twice changes nothing twice, and one that comes too late for its branch or pull request [starts nothing](intake.md#resolution). Other events are not asked for: installations, repositories and members are read from GitHub anyway, and a check that was to run again has to be asked for again by a person.

The App can be created anyway. Checks, source access and sign-in work, because the controller makes those calls. Pushes and pull requests start nothing: use [polling](intake.md#ref-polling) for pushes. After you put the controller behind a public HTTPS address, enable the webhook in the App's settings on GitHub and subscribe to the events below.

## Permissions and events

| Permission | Access | For |
|---|---|---|
| `checks` | write | Publishing checks |
| `contents` | read | Reading pipelines and source code |
| `pull_requests` | read | Pull request events, and asking GitHub for the merge that is tested |
| `metadata` | read | Required by GitHub |
| `members` (organization) | read | Members of [GitHub-backed organizations](accounts.md#take-the-members-from-github), and the proof when an installation is bound |
| `actions` | read | Runner mode: which jobs wait |
| `organization_self_hosted_runners` (organization) | write | Runner mode: registering a runner in an organization |
| `administration` | write | Runner mode: registering a runner for a personal account, which has no organization |

Events: `push`, `pull_request`, `check_run`, `check_suite`, `repository`, `organization`, `membership`, `member`, `team`, `workflow_job`. GitHub sends `installation` and `installation_repositories` to every App. `check_run` also tells of the checks of other Apps, which a run shows [beside its own](checks.md#what-others-say-of-the-commit).

None of these lets Sentinel or a job change a repository's files. Four features need more. Add the permission in the App's settings on GitHub; the owner of each installation is then asked to accept it, and until they do everything else keeps working.

| Feature | Add |
|---|---|
| Runs for a [merge queue](intake.md#merge-groups) | `merge_queues` read, and the event `merge_group` |
| [First pipeline](sources.md#the-first-pipeline) as a pull request | `contents` write, `pull_requests` write |
| [Runner label change](#the-runner-label-pull-request) as a pull request | the same two, and `workflows` write |
| [Jobs that write to GitHub](#let-jobs-write) | what the jobs declare |

## Let jobs write

A job can ask for a [GitHub token](pipeline-schema.md#github-token-permissions), but never for more than the App has. Choose *Jobs may publish to GitHub* when you create the App, and it asks for `contents`, `issues`, `packages` and `pull_requests` write from the start. For an App that exists:

1. Its owner opens the App's settings on GitHub, *Permissions & events*, and sets the permission.
2. The owner of each account it is installed on accepts the change, in the installation's settings on GitHub.
3. Push again. Until then the pipeline is refused with `app_permission`, and the check has the link.

This alone gives no job anything: a job has to declare the permission, and may write only [from the refs you allow](sources.md#where-jobs-may-write). Whoever can push to such a ref can use the token, so protect it. Each token is for one repository, is sealed in the database while its job runs, and is revoked when the job ends. If GitHub does not answer then, it is asked again until the token's hour is over.

## Runner mode permissions

The App has them from the start, but Sentinel checks them only for an organization that turns [runner mode](runner-mode.md) on. Turning it on is refused while one of its installations lacks one, and the answer names what is missing:

| | Organization | Personal namespace |
|---|---|---|
| Learn of waiting jobs | `actions` read | `actions` read |
| Register a runner | `organization_self_hosted_runners` write | `administration` write |

When a permission is withdrawn on GitHub, the next queued job is refused with `runner_permissions`. Nothing has to be restarted in either direction.

## The runner label pull request

Moving a repository's GitHub Actions jobs to Sentinel's runners changes their `runs-on` labels, in one pull request on the branch `sentinel/runner-labels` ([workflow analysis](runner-mode.md#move-the-jobs)). Without the write permissions above you still see the change and can commit it by hand.

A token made for a pull request or a job is good for that one repository. All other tokens stay as narrow as their use: reading source code uses `contents: read`.

## What is stored where

The App's private key, client secret and webhook secret are in the database, sealed with `master.key`. They are part of a [backup](operate.md#back-up) only together with that key. No answer, log line, audit entry or diagnostic bundle contains them.

Removing an App forgets its credentials and disconnects what was installed through it: those repositories stop building until another App shows them again. The App stays on GitHub until its owner deletes it there.

## From the machine

For an App made by hand, for GitHub Enterprise Server, and to give an App a new private key or secret:

```sh
sudo sentinel admin github add --tenant acme < app.json     # without --tenant: shared by all that have none
sudo sentinel admin github list
sudo sentinel admin github remove --app gha_...
```

```json
{"app_id": 1234, "private_key": "the .pem file GitHub gave you, line ends as \n", "webhook_secret": "16 to 256 printable ASCII characters",
 "client_id": "Iv23…", "client_secret": "…", "web_url": "https://github.example", "api_url": "https://github.example/api/v3"}
```

`webhook_secret`, the client pair (sign-in) and the two addresses (github.com) can be left out. The controller asks GitHub who the App is, so it has to be reachable. The answer names the `webhook_path` to enter on GitHub, and `list` also the `sign_in_path` at which the organization's people sign in; the callback address for sign-in is `{public_url}/auth/github/callback`, the setup address `{public_url}/setup/github/installed`. Adding an App that is there already replaces all its credentials. Delete `app.json` afterwards.

## Failure modes and recovery

| What happened | What to do |
|---|---|
| `404` after returning from GitHub | The attempt is older than 10 minutes, was used, or belongs to another session: start again |
| `502 upstream_failed` while creating | GitHub may have made the App already. Delete it in its settings on GitHub, then start again |
| `409`, reason `configured` | Someone else was faster. Delete the second App on GitHub |
| `409`, reason `another_account` | The App landed on another account than its owner's. Nothing is connected; follow the page to the right one |
| `409`, reason `not_connectable` | The account cannot be connected here. The audit log of the platform says why |
| `403`, reason `link_github` | Link your GitHub account to your Sentinel account first |
| The tab was closed on GitHub, or an owner there had to approve the request | Open *GitHub* or *Add repositories* of the organization. An App of its own that is installed meanwhile is shown there, with a button that connects it. For a shared App, follow the installation link again |
| An App is shown as not usable | `master.key` does not open its private key: [give it a new one](#from-the-machine). Only what comes through this App waits |
| The controller does not start: `master.key` is missing or does not match | Restore the key, or a backup made before the App was created |

## HTTP contract

Paths are under `/api/v1`. All need a browser session, not an API credential; a `POST` needs the CSRF header. `details.reason` tells refusals apart.

| Route | Body | Answer |
|---|---|---|
| `GET /tenants/{slug}/github/app` | | Member: `{app: {id, github_id, slug, name, html_url, owner, shared, usable}, public_url, webhook_url, sign_in_url, webhook_reachable, reason, can_create, create_refusal, install_url}`, `app` null when there is none. Only an administrator sees the three addresses and `create_refusal` (`configured`, `no_public_url`, `public_url_has_path`, `no_master_key`, `forbidden`). `shared` means that every organization that shares the App sees its name and owner |
| `POST /tenants/{slug}/github/app/manifest` | `{"owner": {"kind": "organization", "login"}}` or `{"owner": {"kind": "user"}}`, optional `public` and `jobs_write` (default no), `reason` | `{action_url, manifest, state, expires_ms}`. The page posts a form with the field `manifest` to `action_url` |
| `DELETE /tenants/{slug}/github/app` | optional `{reason}` | `{removed, html_url}`: the organization's own App only |
| `POST /tenants/{slug}/github/app/sign-in-address` | optional `{reason}` | Another [sign-in address](accounts.md#sign-in) for the organization's own App; the answer is as for `GET` |
| `GET\|DELETE /github/app`, `POST /github/app/manifest` | as above, `public` by default | The same for the shared App. Platform administrators |
| `GET /github/apps` | | `{apps}`: every App with its `organization`. Platform administrators |
| `POST /github/app/conversion` | `{code, state}` | `{app, install_url}`. The state says whose App it is |
| `POST /tenants/{slug}/github/installation-url` | `{}` or `{reason}` | `{install_url, expires_ms}` |
| `GET\|POST /tenants/{slug}/github/app/installation` | optional `{reason}` | The organization's own App on the account that owns it. `GET`: `{account}`, `null` while it is not installed. `POST` binds it: `{tenant, account}`, or `409` with `not_installed` |
| `POST /github/app/installation` | `{installation_id, state, setup_action}`, optional `account` | `{tenant, account}`; `409` with `another_account`, the `account`, the App's `owner` and a new `state` and `install_url`: send the same again with that state and `account` to bind it all the same; `403` with `foreign_installation`, `cross_account`, `not_org_owner`, `link_github` or `tenant_mismatch`; `409` with `not_connectable` or `not_configured` |

GitHub returns the browser to `/setup/github/created` and `/setup/github/installed` in the web interface, which call the conversion and the installation route.
