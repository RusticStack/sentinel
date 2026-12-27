# GitHub App

Sentinel talks to GitHub through one GitHub App per deployment. A platform administrator creates it from the web interface; nothing is copied by hand. Each organization's administrator then installs it on a GitHub account and chooses [repositories](sources.md#repositories-of-a-github-installation).

The App reads source code, receives events, publishes [checks](checks.md), confirms who belongs to a GitHub organization and, if you use [runner mode](runner-mode.md), registers runners. People can sign in with it too ([GitHub sign-in](accounts.md#sign-in)).

## Before you start

| Needed | Why |
|---|---|
| `public_url` in `server.toml`: the address of the web interface, without a path | GitHub sends the browser and its webhooks there |
| `<data_dir>/master.key` (made at the first start) | The App's private key and secrets are [sealed](operate.md#the-key) with it |
| None of `github-app.json`, `github-webhook.json` and `github-sign-in.json` in the data directory | Files take precedence over an App created here |
| Platform administrator, signed in, with a recent [step-up](accounts.md#confirm-it-is-you) | It is the deployment's identity on GitHub |

Only github.com is supported this way. For GitHub Enterprise Server, make the App by hand and [configure it with files](deployment.md#github-ingress).

## The flow

1. **Create.** Choose the GitHub account that will own the App, your own or an organization's, and confirm on GitHub's page. A private App can be installed only on the account that owns it: choose *public* when the deployment serves several GitHub accounts.
2. GitHub sends you back. The controller fetches the App's key and secrets, seals them and puts the App in force. No restart is needed.
3. **Install.** An administrator of the organization in Sentinel follows the installation link and picks the account and its repositories on GitHub.
4. GitHub sends the browser back, and Sentinel binds the installation to that organization.

Each trip to GitHub must be finished within 10 minutes, in the session that started it, and works once.

GitHub's redirect names an installation, but anyone could type that address, so binding needs proof:

| The installation is on | Who may bind it |
|---|---|
| A personal account | The person whose linked GitHub identity is that account |
| An organization | An active owner of that GitHub organization, and only to an organization in Sentinel, not to a personal namespace |

A platform administrator is exempt from this proof, but gives a reason and a recent step-up for an organization they do not belong to. An installation belongs to one organization at a time: [release it](sources.md#repositories-of-a-github-installation) before another binds it.

## Webhooks

GitHub delivers events from the internet to `https://YOUR-HOST/api/v1/hooks/github`. When `public_url` cannot be reached from there, the setup page says so, with the reason:

| Reason | Meaning |
|---|---|
| `no_public_url` | `public_url` is not set; the App cannot be created |
| `not_https` | It is an `http://` address |
| `private_address` | A loopback, private or link-local address, or a name such as `*.local`, `*.internal`, `*.lan` |
| `tailnet_only` | A Tailscale name or address |
| `single_label_host` | A name without a dot |

A public name that resolves to a private address is not noticed; GitHub's list of deliveries in the App's settings shows it.

The App can be created anyway. Checks, source access and sign-in work, because the controller makes those calls. Pushes and pull requests start nothing: use [polling](intake.md#ref-polling) for pushes. After you put the controller behind a public HTTPS address, enable the webhook in the App's settings on GitHub and subscribe to the events below.

## Permissions and events

| Permission | Access | For |
|---|---|---|
| `checks` | write | Publishing checks |
| `contents` | read | Reading pipelines and source code |
| `pull_requests` | read | Pull request events |
| `metadata` | read | Required by GitHub |
| `members` (organization) | read | Members of [GitHub-backed organizations](accounts.md#take-the-members-from-github), and the proof when an installation is bound |
| `actions` | read | Runner mode: which jobs wait |
| `organization_self_hosted_runners` (organization) | write | Runner mode: registering a runner in an organization |
| `administration` | write | Runner mode: registering a runner for a personal account, which has no organization |

Events: `push`, `pull_request`, `check_run`, `check_suite`, `repository`, `organization`, `membership`, `member`, `team`, `workflow_job`. GitHub sends `installation` and `installation_repositories` to every App.

None of these lets Sentinel change a repository's files. Three features need more. Add the permission in the App's settings on GitHub; the owner of each installation is then asked to accept it, and until they do everything else keeps working.

| Feature | Add |
|---|---|
| Runs for a [merge queue](intake.md#merge-groups) | `merge_queues` read, and the event `merge_group` |
| [First pipeline](sources.md#the-first-pipeline) as a pull request | `contents` write, `pull_requests` write |
| [Runner label change](#the-runner-label-pull-request) as a pull request | the same two, and `workflows` write |

## Runner mode permissions

The App has them from the start, but Sentinel checks them only for an organization that turns [runner mode](runner-mode.md) on. Turning it on is refused while one of its installations lacks one, and the answer names what is missing:

| | Organization | Personal namespace |
|---|---|---|
| Learn of waiting jobs | `actions` read | `actions` read |
| Register a runner | `organization_self_hosted_runners` write | `administration` write |

When a permission is withdrawn on GitHub, the next queued job is refused with `runner_permissions`. Nothing has to be restarted in either direction.

## The runner label pull request

Moving a repository's GitHub Actions jobs to Sentinel's runners changes their `runs-on` labels, in one pull request on the branch `sentinel/runner-labels` ([workflow analysis](runner-mode.md#move-the-jobs)). Without the write permissions above you still see the change and can commit it by hand.

A token made for a pull request is good for that one repository. All other tokens stay as narrow as their use: reading source code uses `contents: read`.

## What is stored where

The App's private key, client secret and webhook secret are in the database, sealed with `master.key`. They are part of a [backup](operate.md#back-up) only together with that key. No answer, log line, audit entry or diagnostic bundle contains them.

An App made here cannot be replaced or deleted through the interface. To rotate its private key or webhook secret, change it on GitHub and configure the App with files. To go from files to an App made here, stop the controller, remove the three files and start it again.

## Failure modes and recovery

| What happened | What to do |
|---|---|
| `404` after returning from GitHub | The attempt is older than 10 minutes, was used, or belongs to another session: start again |
| `502 upstream_failed` while creating | GitHub may have made the App already. Delete it in its settings on GitHub, then start again |
| `409`, reason `configured` | Someone else was faster. Delete the second App on GitHub |
| `409`, reason `files` | A file in the data directory configures the App |
| `403`, reason `link_github` | Link your GitHub account to your Sentinel account first |
| `400` after asking to install | An owner of the GitHub organization has to approve the request; then bind it from the organization's settings |
| The controller does not start: `master.key` is missing or does not match | Restore the key, or a backup made before the App was created |

## HTTP contract

Paths are under `/api/v1`. All need a browser session, not an API credential; a `POST` needs the CSRF header. `details.reason` tells refusals apart.

| Route | Body | Answer |
|---|---|---|
| `GET /github/app` | | `{configured, source, app: {id, slug, name, html_url, owner}, public_url, webhook_url, webhook_reachable, reason, can_create, create_refusal, install_url}`. `source` is `files`, `manifest` or `null`. Only a platform administrator sees the two addresses and `create_refusal` (`files`, `configured`, `no_public_url`, `public_url_has_path`, `no_master_key`, `forbidden`) |
| `POST /github/app/manifest` | `{"owner": {"kind": "user"}}` or `{"owner": {"kind": "organization", "login"}}`, optional `public` | `{action_url, manifest, state, expires_ms}`. The page posts a form with the field `manifest` to `action_url` |
| `POST /github/app/conversion` | `{code, state}`, optional `tenant`, `reason` | `{app, install_url}` |
| `POST /tenants/{slug}/github/installation-url` | `{}` or `{reason}` | `{install_url, expires_ms}` |
| `POST /github/app/installation` | `{installation_id, state, setup_action}` | `{tenant, account}`; `403` with `foreign_installation`, `cross_account`, `not_org_owner`, `link_github` or `tenant_mismatch`; `409` with `bound_elsewhere` or `not_configured` |

GitHub returns the browser to `/setup/github/created` and `/setup/github/installed` in the web interface, which make the last two kinds of call.
