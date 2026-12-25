# One-click GitHub App setup

Implemented in `sentinel-github::manifest` (the manifest, the conversion, webhook reachability), `sentinel-store::github_app` (one-time states, the sealed App, installation binding), `sentinel-api` (`crates/sentinel-api/src/github_app.rs`, the routes below) and the controller's start-up (`crates/sentinel/src/source_admin.rs`, `service.rs`), with metadata migration **56**. The web interface's pages `/setup/github/created` and `/setup/github/installed` relay GitHub's redirects to these routes ([web interface](web-ui.md)).

A self-hosted operator never writes `.env` entries or creates the GitHub App by hand: a platform administrator asks the controller for a [GitHub App manifest](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest), GitHub registers the App from it, and the controller exchanges the code GitHub hands back for the App's identity and credentials, seals them in the database and puts the App in force at once — checks, installation tokens, source access, membership checks, the webhook and GitHub sign-in — without a restart. Each organization's administrator then installs the App and binds the installation to their organization from the web interface.

## Before you start

| Needs | Why | Without it |
|---|---|---|
| `public_url` set, as the web interface's origin with no path ([configuration](configuration.md)) | GitHub sends the browser back to `{public_url}/setup/github/created` and `/setup/github/installed`, and delivers webhooks to `{public_url}/api/v1/hooks/github` | `can_create: false`, `create_refusal: "no_public_url"` or `"public_url_has_path"`; the manifest route answers `409` |
| `<data_dir>/master.key` (`sentinel admin key create`) | the App's private key, client secret and webhook secret are sealed with it ([sealed storage](sealed-storage.md)) | `create_refusal: "no_master_key"`, `409` |
| none of `github-app.json`, `github-webhook.json`, `github-sign-in.json` in the data directory | files take precedence (below) | `create_refusal: "files"`, `409` |
| a platform administrator's browser session with a recent [step-up](step-up.md) | creating the deployment's GitHub identity is a privileged platform change | `403` (`details.step_up` when only the step-up is missing) |

GitHub Enterprise Server is not supported by one-click setup yet: the routes always address `github.com` and `api.github.com`. (`GithubAppSetup.web_url` and `api_url` in `sentinel-api` hold those origins; the shipped controller never sets them, and they exist so tests can point the flow at the loopback GitHub double. Making them configuration would be the Enterprise Server feature.) A GHES deployment keeps configuring the App by files (`api_url` in `github-app.json`, `web_url`/`api_url` in `github-sign-in.json`).

## The flow

1. **Ask for a manifest.** `POST /api/v1/github/app/manifest` with `{"owner": {"kind": "user"}}` (the administrator's own GitHub account) or `{"owner": {"kind": "organization", "login": "<org>"}}`, and optionally `"public": true` (default `false`). The controller mints a state (below) and answers `{action_url, manifest, state, expires_ms}`. `action_url` is `https://github.com/settings/apps/new?state=S` or `https://github.com/organizations/<org>/settings/apps/new?state=S`; the web page posts a form there whose field `manifest` is the `manifest` text. The manifest names the App `<instance name> <6 hex>` (the instance name from first-run setup reduced to letters, digits and spaces, `Sentinel` without one; at most 34 characters, GitHub's limit; the suffix keeps it unique on GitHub), and sets:

   | Field | Value |
   |---|---|
   | `url` | `public_url` |
   | `hook_attributes` | `{"url": "{public_url}/api/v1/hooks/github", "active": <webhook reachable>}` |
   | `redirect_url` | `{public_url}/setup/github/created` |
   | `callback_urls` | `["{public_url}/auth/github/callback"]` — sign-in through the App's OAuth client ([GitHub sign-in](github-sign-in.md#browser-routes)) |
   | `setup_url`, `setup_on_update` | `{public_url}/setup/github/installed`, `true` |
   | `public` | `false` unless asked; a private App can be installed only on the account that owns it, so a deployment serving several GitHub accounts asks for `true` (or flips it later in the App's settings) |
   | `default_permissions`, `default_events` | the table below; events only with an active webhook |

2. **GitHub registers the App** under the chosen account after the person confirms, and redirects the browser to `{public_url}/setup/github/created?code=C&state=S`. That navigation comes from github.com, so the browser withholds the `SameSite=Strict` session cookie; the page is sentinel-web's, and it calls the controller same-origin, where the cookie and the CSRF header are sent.
3. **Convert.** `POST /api/v1/github/app/conversion {"code": C, "state": S}` (optionally `"tenant": "<slug>"` and `"reason"`, below). The controller spends the state, then — and only the controller, never sentinel-web — calls `POST https://api.github.com/app-manifests/{code}/conversions` through the bounded GitHub client (10 s, 64 KiB, no redirects, unauthenticated as GitHub requires). GitHub returns the App's id, slug, name, owner, page, OAuth client id and secret, webhook secret and private key, once. The controller validates them, seals the three secrets and stores the row in one writer transaction (audited `github-app-created`, detail `app <id> <slug>`), then puts the App in force (below). The answer is `{"app": {id, slug, name, html_url, owner}, "install_url"}`: public facts only.
4. **Install.** `install_url` is `https://github.com/apps/<slug>/installations/new`; with `"tenant"` in the conversion body, or from `POST /api/v1/tenants/{slug}/github/installation-url {}` (optionally `{"reason"}`), it carries a state minted for that tenant: `…/installations/new?state=S2`, `{install_url, expires_ms}`. The person picks the account and repositories on GitHub; GitHub redirects to `{public_url}/setup/github/installed?installation_id=I&setup_action=install&state=S2` (`update` when an installation's settings change).
5. **Bind.** The page posts `POST /api/v1/github/app/installation {"installation_id": I, "state": S2, "setup_action": "install"|"update"}`. The controller spends S2, reads `GET /app/installations/I` **as the App** (its JWT), proves the person may bind it (below), records the fresh snapshot and binds the installation to the tenant S2 was minted for through the existing binding rule ([admission](admission.md)): `{"tenant": "<slug>", "account": "<GitHub login>"}`. Repositories are then bound to sources as before ([sources](sources.md)).

## Who may do each step

| Step | Who | Notes |
|---|---|---|
| `GET /github/app` | anyone signed in | a platform administrator also sees `public_url`, `webhook_url` and `create_refusal`; everyone else gets them as `null` and `can_create: false`. No secret is in either view |
| manifest | platform administrator, browser session, fresh step-up | the step-up is checked in the writer transaction that mints the state (`Authority::require_privileged`) |
| conversion | platform administrator, browser session, **the same session** that asked for the manifest | the state carries the step-up forward: a person who stepped up and was sent to GitHub is not asked again on return |
| installation link | the tenant's administrator; a platform administrator outside the tenant gives a `reason` and a fresh step-up (`platform-override`, as for membership changes) | `installation_binding = super-admin-only` ([admission](admission.md)) leaves only platform administrators able to bind |
| binding | the person who minted S2, in the same session | plus the account proof below |

A bearer credential or OAuth token gets `invalid_request` from every mutation here: the states are bound to a browser session.

### Proving the installation

GitHub's redirect names an installation, but anyone can type `installation_id=I` into that URL. The controller believes nothing from it:

- `GET /app/installations/I` must answer for **this** App (another App's installation, or none, is `403` `details.reason: "foreign_installation"`);
- an installation on a **personal** account binds only for a person whose linked GitHub identity ([GitHub sign-in](github-sign-in.md#linking-from-a-signed-in-session)) has that account's numeric id (`cross_account`);
- an installation on an **organization** binds only for an active **owner** of that organization, asked through the installation with the same membership token, login and organization-id checks the membership lane uses (`not_org_owner`; `link_github` when the person has no linked GitHub identity), and only to an organization tenant, never a personal namespace (`tenant_mismatch`);
- an installation already bound to another tenant stays there (`409`, `bound_elsewhere`): unbind it first; the same tenant again (`setup_action=update`) is `200` and changes nothing.

A platform administrator is exempt from the GitHub-account proof (they may already bind any installation host-locally), not from the tenant rules. The tenant always comes from the state, never from the request, so a state minted for one organization cannot bind into another.

## States

| Rule | Value |
|---|---|
| Entropy | 256 bits (`Secret::generate`, the OS generator; panics rather than falling back) |
| Stored | its BLAKE3 digest only (`github_app_states`), with the purpose, account, session id, tenant (installations), creation and expiry |
| Lifetime | 10 minutes. Enough to read GitHub's form and confirm it; short enough that a state left in a browser history is dead soon after. GitHub's own code lives an hour, so the state is the tighter bound |
| Use | once: spending sets `used_ms` in the writer, and a trigger refuses to clear it or change anything else |
| Bound to | the purpose (manifest or installation), the account, the session that minted it and, for an installation, the tenant |
| Bounds | at most 16 per account (minting more drops the oldest); expired rows are purged by the maintenance tick, 1,000 per pass |

Every refusal — unknown, malformed, spent, expired, another purpose, another account or another session — is the same `404 not_found` with one message, and is audited as `github-app-state-refused` with the detail `<manifest|installation> <unknown|foreign|replayed|expired>` (at most five rows per account in ten seconds). A refused state never reaches GitHub. The outbound slot is taken before the state is spent, so a `rate_limited` answer (another GitHub call in flight) never burns one; a GitHub failure after the state was spent does, and the person starts again.

## What is stored where

`github_app` (one row, migration 56): `app_id`, `slug`, `name`, `owner`, `owner_id`, `html_url`, `client_id`, `created_by`, `created_ms` in plain columns, and `sealed_key`, `sealed_client_secret`, `sealed_webhook_secret` sealed with `master.key` under a context naming the column and the App id, so a value moved to another column or another App does not open. The secrets are sealed before they reach the writer thread. A trigger refuses any change except a forward reseal. `admin key rotate|reseal|retire`, the start-up key check (the controller refuses to start when `master.key` is missing or does not open them) and backups' key-id check include the three columns ([sealed storage](sealed-storage.md)).

The private key, client secret and webhook secret never appear in an HTTP answer, an error message, a log line, an audit row or the diagnostic bundle; GitHub's error bodies are never echoed (a failed call is `502 upstream_failed` with a fixed message). The conversion's response text is wiped once parsed, and the in-memory copies are wiped when dropped. `crates/sentinel-api/tests/github_app.rs` asserts it with canary values.

**Installation tokens on the wire.** An installation token (held in a type that wipes itself) is sent as `authorization: Bearer <token>`. That header value is built into one exactly sized buffer (`sentinel_github::http`, `BearerBuffer`) that is overwritten with zeros the moment the request has copied it, with a wipe on drop as well, so the token's text never survives in a freed formatted string. The wipe stops where Sentinel's code does: the request holds its own `HeaderValue` (a copy the `http` crate makes and frees without clearing), the HTTP client (`ureq`) serializes the request into its connection's reused output buffer, which keeps the header until the next request overwrites it, and TLS keeps record buffers; none of these is wiped, and none can be without replacing the HTTP stack. The header value is marked sensitive so a debug print of the request never shows it, `ureq`'s own request logging redacts every header outside a short allow-list, and no Sentinel log line, error or diagnostic includes it. A token that is not a valid header value is refused as `authorization` without being echoed. The unit tests prove the buffer holds no token byte after its wipe; what the client's internal buffers retain is read from its source, not measured, and a memory-forensics check on a verification host is not part of this repository's evidence.

## Precedence and activation

**Files win.** When any of `github-app.json`, `github-webhook.json` or `github-sign-in.json` exists in the data directory, the deployment is configured by files exactly as before: every component reads the files at start, `GET /github/app` reports `source: "files"`, and the manifest and conversion routes answer `409 conflict` with `details.reason: "files"`. A stored App is then not used (start-up logs `github_app_stored_ignored`). To move from files to one-click setup, stop the controller, remove the three files and start it again. A fresh install without files uses the manifest flow.

**In force without a restart.** The App lives in one shared holder (`sentinel_github::app::Current`, set at most once, read with one atomic load), which installation tokens, source access for intake and polling, and the controller's spec resolution read on every use. A conversion sets it, the webhook secret (the hook route reads it with one atomic load per delivery; no database round trip) and sign-in through the App's OAuth client, then starts the check publisher, the reconciliation lane and the membership lane, and logs `github_app_activated` (the App id and slug). Membership timing uses the defaults (`member_recheck_secs` 3,600, `member_grace_secs` 86,400). On the next start the controller opens the stored App with `master.key` and puts it in force the same way. Check links (`details_url`) use the controller's `public_url`.

There is no route to replace or delete a stored App: a second manifest is `409` (`configured`). Rotating the App's private key or webhook secret is done on GitHub and, today, needs the files path.

## Webhook reachability

GitHub delivers webhooks from the internet, so it must reach `{public_url}/api/v1/hooks/github` over HTTPS. `GET /github/app` reports `webhook_reachable` and, when false, `reason`, judged from `public_url` alone (no name is resolved):

| `reason` | When |
|---|---|
| `no_public_url` | `public_url` is not set (`webhook_url` is `null`; the manifest is refused) |
| `not_https` | `public_url` is `http://` (only allowed for a loopback host) |
| `private_address` | a loopback, private (RFC 1918, IPv6 unique-local), link-local or unspecified address; `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.lan`, `*.home.arpa` |
| `tailnet_only` | a Tailscale name (`*.ts.net`) or address (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). Tailcat addresses name worker links, never an HTTP origin, so they never appear in `public_url` |
| `single_label_host` | a host name without a dot |

A public name that resolves to a private address is not caught here; GitHub's delivery log for the App shows those failures.

An unreachable controller can still create the App: everything outbound works — check runs publish, installation tokens and source access work, sign-in works, membership is re-checked on its schedule. The manifest then registers the webhook **inactive** and subscribes to no events (GitHub offers events only with an active webhook), and the web page must say plainly that GitHub cannot deliver events: pushes and pull requests will not trigger runs, rerequested checks and membership changes are not seen at once. Bind repositories with [ref polling](intake.md#ref-polling) instead (`sentinel admin source poll`), or put the controller behind a public HTTPS origin and then, in the App's settings on GitHub, enable the webhook (its URL and secret are already set) and subscribe to the events below. GitHub's form takes an `http://` webhook URL, but Sentinel never registers one: `not_https` only arises for a loopback host, which GitHub cannot reach either.

## Permissions and events

The App is one App, as the plan decided (16.10): the permissions every feature can need are in its
manifest, so a deployment stays one click and one binding, and what is conditional is the **check**,
not the request — runner mode's two are verified only for a tenant that turns it on
([runner mode](#runner-mode-permissions)), and guided migration's three only for a tenant that
starts a migration ([migration](#migration-permissions)).

| Permission | Access | Why |
|---|---|---|
| `actions` | read | required to receive `workflow_job` events, which is how a runner-mode job arrives ([intake](intake.md#runner-mode-jobs)); verified only for a tenant with runner mode on |
| `administration` | write | register a just-in-time self-hosted runner in a **personal** namespace, which has no organization ([runner mode](#runner-mode-permissions)); verified only with runner mode on |
| `checks` | write | publish check runs and suites ([checks](checks.md)); also what `check_run`/`check_suite` events need |
| `contents` | write | source tokens for resolution, jobs and polling, and reconciliation ([intake](intake.md), [sources](sources.md)), which are minted narrowed to `contents: read`; also what `push` events need. Write is the migration branch ([migration](#migration-permissions)), verified only with a migration on |
| `metadata` | read | GitHub's mandatory baseline; the repository and collaborator-permission reads of membership derivation |
| `organization_self_hosted_runners` (organization) | write | register a just-in-time self-hosted runner in an organization ([runner mode](#runner-mode-permissions)); verified only with runner mode on |
| `pull_requests` | write | required to receive `pull_request` events (intake); write is the migration's pull request ([migration](#migration-permissions)), verified only with a migration on |
| `workflows` | write | commit a change under `.github/workflows/`, which GitHub grants separately from `contents` ([migration](#migration-permissions)); verified only with a migration on |
| `merge_queues` | read | **not requested by the manifest**: GitHub delivers `merge_group` events only to an App that holds it, and it is granted on GitHub to a deployment whose repositories use a merge queue (intake, [sources](sources.md#merge-groups)). A repository without a queue never emits the event, so nothing needs it until then ([CLAUDE.md](../CLAUDE.md): a feature that needs more asks for it only when a tenant turns it on) |
| `members` (organization) | read | membership of GitHub-backed organizations ([GitHub sign-in](github-sign-in.md#github-backed-organizations)) and the owner proof when binding an organization's installation |

Sign-in reads only the numeric account id (`GET /user`) and asks no scope or account permission; email is never an identity.

Events the manifest subscribes to: `push`, `pull_request`, `check_run`, `check_suite`, `repository`, `organization`, `membership`, `member`, `team`, `workflow_job`. `installation` and `installation_repositories` reach every App without a subscription.

`merge_group` is the one intake event the manifest does not ask for, because it
needs the repository permission **Merge queues: read** and a repository that uses
no merge queue never emits it. A deployment whose repositories do use one grants
that permission to the App on GitHub (Settings → Developer settings → the App →
Permissions) and subscribes to the event there; without both, GitHub delivers
nothing for a queued group and the queue sees no Sentinel checks — the App's
delivery log shows no `merge_group` deliveries, which is how to tell this apart
from a refused delivery (`admin intake list` shows none). Existing installations
get the permission with their next accepted permission change; GitHub does not
deliver the event until an owner approves it.

## Runner mode permissions

Runner mode needs two permissions the base App does not ([plan 16.10](../plan.md#1610-github-actions-runner-mode)):

| Need | Organization namespace | Personal namespace |
|---|---|---|
| `workflow_job` deliveries | `actions` read | `actions` read |
| Register a just-in-time runner | `organization_self_hosted_runners` write | `administration` write |

They live in the one App's manifest, and the controller **verifies** them per installation, only
for a tenant that turned runner mode on. Nothing here reads a secret: the delivery names the job and
its pull requests, the registration call issues the runner's own configuration, and Sentinel never
asks for an Actions secret ([runner mode](runner-mode.md#actions-secrets-are-githubs)). Enabling is refused while any of the tenant's live
installations lacks one — every installation it administers, whether or not a repository is bound
through it yet — and the answer names exactly what is missing:

```json
{"schema": "sentinel.error/1", "code": "conflict", "retryable": false,
 "message": "the GitHub App's installations do not grant what runner mode needs",
 "details": {"missing": ["actions", "organization_self_hosted_runners"]}}
```

`GET /tenants/{slug}/runner-mode` states the same thing before anyone tries: the classes this
deployment serves ([configuration](configuration.md#runner-classes)), the names still missing, and —
once the switch is on — whether the tenant serves jobs of fork pull requests
([runner mode](runner-mode.md#fork-pull-requests)).
Granting a permission is a change on GitHub's side (the App's settings, then the installation's
approval); the next installation snapshot the controller reads records it, and the switch is
accepted. **Withdrawing** one is the same path in reverse and needs no restart: the snapshot drops
the bit and the next queued job is refused at once with `failed:runner_permissions` and an audit
row ([intake](intake.md#runner-mode-jobs)).

Removing the App is stronger: `installation` `deleted` (or `suspend`) suspends the installation and
clears every runner permission in the same transaction, so the repositories it authorized are no
longer delivery targets at all — GitHub's next `workflow_job` is answered
`{"ignored": "unbound_repository"}` before a row exists, and nothing is provisioned. An installation
abandoned by a `repository` rename loses only that repository's binding the same way.

The manifest now subscribes to `workflow_job`, so an installation approved before this release
receives no such event and grants none of the three permissions until an owner approves the
change; until then enabling runner mode is refused naming them.

What those permissions are used for, once runner mode is on
([intake](intake.md#demand-provisioning-and-reconciliation)):

| Call | Credential | What it does |
|---|---|---|
| `POST /orgs/{org}/actions/runners/generate-jitconfig` | installation token, `organization_self_hosted_runners: write` | registers one ephemeral runner in the deployment's runner group (`runner_group_id`) with the class label, and returns the runner object and `encoded_jit_config` |
| `POST /repos/{owner}/{repo}/actions/runners/generate-jitconfig` | installation token, `administration: write` | the same for a personal namespace, which has no organization, without a runner group |
| `DELETE /orgs/{org}/actions/runners/{id}`, `DELETE /repos/{owner}/{repo}/actions/runners/{id}` | the same as above | removes a registration a runner left behind; a `404` is the state we wanted, because an ephemeral runner de-registers itself after its job |
| `GET /repos/{owner}/{repo}/actions/runs?status=queued`, `GET .../runs/{id}/jobs?filter=queued` | the same as above | the reconciliation pass's reading of GitHub's own queue |

The owner and repository of a personal namespace come from the binding's remote
(`https://github.com/owner/repository.git`); a remote on another host is not one this build can
register a runner for, and the lease is released rather than registered somewhere else. The
configuration is never stored in plaintext and never logged: it is sealed at rest under the
controller's master key with a context that binds the tenant, the repository and the lease, and
delivered once over worker protocol 13 ([worker link](worker-link.md#protocol-13-runner-leases)).

## Migration permissions

Guided migration ([plan 16.5](../plan.md#165-guided-github-actions-migration)) writes to the
tenant's repositories: it commits a `sentinel/migrate` branch and opens the pull request that
swaps the `runs-on:` labels. That needs three permissions the base App only reads with:

| Need | Organization namespace | Personal namespace |
|---|---|---|
| Commit the migration branch | `contents` write | `contents` write |
| Open and update the pull request | `pull_requests` write | `pull_requests` write |
| Commit under `.github/workflows/` | `workflows` write | `workflows` write |

All three are repository permissions, so a personal namespace's installation is asked for exactly
what an organization's is — unlike runner mode, whose runner registration differs by account kind.
A person can therefore migrate their own repositories, which Blacksmith's wizard cannot.

They are in the one App's manifest: an installation created after this release holds them from
the start, and one created before it keeps the base set until its owner approves the change on
GitHub (the App's settings, then the installation). The controller **verifies** them per
installation, only for a tenant that starts a migration. Starting one is refused while any of the
tenant's live installations lacks one — every installation it administers, whether or not a
repository is bound through it yet — and the answer names exactly what is missing:

```json
{"schema": "sentinel.error/1", "code": "conflict", "retryable": false,
 "message": "the GitHub App's installations do not grant what a migration writes with",
 "details": {"missing": ["contents", "pull_requests", "workflows"]}}
```

`GET /tenants/{slug}/migration` states the same thing before anyone tries: the switch and the
names still missing. The switch is `tenants.migration_mode` (migration **75**) and it is off until
a tenant administrator turns it on; `POST /tenants/{slug}/migration` does that and audits
`migration-mode-changed`. Both routes require `tenant:admin`, because both are about writing to
the tenant's repositories.

A tenant that never starts a migration keeps the base permissions exactly as before: its
installations are not asked to approve anything, every read path mints the same narrowed
`contents: read` token it always did ([sources](sources.md#github-app-association)), and no
base route consults the three bits. The manifest asks for the union because one App serves every
tenant, which is the rule runner mode's two already follow.

**What a write path does.** Every migration write calls `sentinel_store::migration::authorize`
before it contacts GitHub. That reads the tenant's switch and the installation the repository is
bound through in one statement (`installations.migration_permissions`, what the last snapshot
said) and answers `permitted`, `off`, `missing(["workflows"])` or `unbound`; a refusal is written
to the repository's source audit trail as `migration_off` or `migration_permissions`. A
permission withdrawn on GitHub refuses the very next write — the snapshot that drops the bit is
the one the gate reads, with no restart and no cache — and turning the switch off does the same in
the transaction that writes it.

**What the write does.** A permitted write mints an installation token narrowed to the three
permissions above and to the one repository, verified against its binding's remote exactly as the
source and checks tokens are, and then reads the repository's workflows at the analysed commit,
commits the `runs-on:` diff to the `sentinel/migrate` branch — never to the default branch — and opens
the pull request against it, updating the branch and pull request it already has rather than opening a
second one. A protection rule that declines the update is reported (`409`,
`details.reason: "branch_protected") and the ref is left alone: a migration never forces a write a
repository's settings refuse. The route, the bounds and what is recorded are in
[workflow analysis](workflow-analysis.md#the-pull-request).

**Rollback's one extra permission.** Taking a migration back applies the same three, plus
`administration` write for the native path's settings step, which reads a branch's protection and
puts its required status checks back ([workflow analysis](workflow-analysis.md#rollback)). It is
asked for only when a rollback request carries a `settings` object, so a runner-mode rollback — the
revert pull request — needs nothing beyond the three and an installation that never approved
administration keeps working. GitHub mints a token carrying what the installation grants: a token
that comes back without the permission is refused before any read or write is attempted, and the
answer says `reason: "not_permitted"` with the change still stated, which is the path where a person
applies it by hand.

**The switch's settings write.** The last step of a native migration changes the required status
checks that gate a merge, which is a write to the repository's protection rather than to its files,
and it is the one write Sentinel does not make on its own. Reading protection and rulesets and
changing the required check set both need repository `administration` — already in the one App's
manifest, because runner mode registers a runner in a personal namespace through `administration`
write — and the token is minted asking for it, so a mint that comes back without it is GitHub saying
the installation does not grant it.

Whether Sentinel makes the change at all is the tenant's decision, kept apart from the migration
switch on purpose: `tenants.migration_settings` (migration **77**, off by default) says a tenant lets
Sentinel apply it. Off, the switch answers the preview and a person applies the change, and the next
request with `verify` compares the result. On, `sentinel_store::migration::authorize_settings` admits
the write in the same statement that reads the migration switch and the installation's snapshot, so a
withdrawal on GitHub or a switch turned off refuses the very next write, and a refusal is written to
the repository's audit trail as `migration_settings_off` beside the `migration_off` and
`migration_permissions` the migration gate already writes. Turning the opt-in on audits
`migration-settings-changed` (event **103**) and never requires the installation to grant anything —
the grant is checked where it is used, and a runner-mode switch that cannot read protection at all
refuses its step rather than asserting the gate stood still.
[Migration switch](migration-switch.md#applying-it-the-opt-in) is the whole of it.

**The lifecycle is the existing one.** A permission change arrives as an `installation` delivery,
which queues a refresh; the reconciliation pass reads the installation again and applies the
snapshot (`github_events::apply_installation`), which is where the three bits are recorded. A
`deleted` or `suspend` event suspends the installation and clears them in the same transaction,
and the gate then answers `unbound`. Removing the App is therefore the strongest withdrawal: the
repositories it authorized are no longer delivery targets either ([sources](sources.md)).

## Failure modes and recovery

| What happened | What the person sees | Recovery |
|---|---|---|
| The person closed GitHub's page, or waited past ten minutes | the page's call answers `404` | start again; nothing was created |
| GitHub created the App, but the conversion failed (network, GitHub error) | `502 upstream_failed` | delete the half-created App in its settings on GitHub (Settings → Developer settings → GitHub Apps, or the organization's), then start again |
| GitHub returned a key Sentinel cannot use | `502 upstream_failed` | delete the new App on GitHub, start again |
| Two administrators converted at once | the second gets `409` (`configured`) | delete the second App on GitHub |
| The controller restarted between manifest and conversion | nothing: states are durable | continue |
| `master.key` lost | the controller refuses to start (sealed values present) | restore the key; or restore a backup taken before setup; or, on a fresh deployment, delete the App on GitHub and the database row with the controller stopped |
| The webhook is unreachable | `webhook_reachable: false` and a `reason` | see above |
| An installation was requested by a member and awaits an owner's approval (`setup_action=request`) | `400` | the owner approves on GitHub, then binds from the organization's settings |

## HTTP contract

All under `/api/v1`, JSON, session cookie; `POST`s need the CSRF header. Errors use the uniform body ([protocol](protocol.md#structured-errors)).

| Route | Body | Answer |
|---|---|---|
| `GET /github/app` | — | `{"configured": bool, "source": "files"\|"manifest"\|null, "app": null\|{"id", "slug", "name", "html_url", "owner"}, "public_url": string\|null, "webhook_url": string\|null, "webhook_reachable": bool, "reason": null\|"no_public_url"\|"not_https"\|"private_address"\|"tailnet_only"\|"single_label_host", "can_create": bool, "create_refusal": null\|"files"\|"configured"\|"no_public_url"\|"public_url_has_path"\|"no_master_key"\|"forbidden", "install_url": string\|null}`. For a file-configured App, `app` names only `id` (the rest `null`) until an installation link has read the App from GitHub; `install_url` carries no state |
| `POST /github/app/manifest` | `{"owner": {"kind": "user"} \| {"kind": "organization", "login"}, "public"?: bool}` | `{"action_url", "manifest", "state", "expires_ms"}`; `409` (`details.reason` as `create_refusal`), `403` (+`details.step_up`), `400` |
| `POST /github/app/conversion` | `{"code", "state", "tenant"?, "reason"?}` | `{"app": {...}, "install_url"}`; `404` refused state, `409`, `502 upstream_failed` |
| `POST /tenants/{slug}/github/installation-url` | `{}` or `{"reason"}` | `{"install_url", "expires_ms"}`; `404` unknown tenant, `403`, `400` reason missing, `409` (`not_configured`) |
| `POST /github/app/installation` | `{"installation_id", "state", "setup_action"}` | `{"tenant", "account"}`; `404` refused state, `403` with `details.reason` (`foreign_installation`, `cross_account`, `not_org_owner`, `link_github`, `tenant_mismatch`), `409` (`bound_elsewhere`, `not_configured`), `502 upstream_failed` |

Calls to GitHub from these routes take one outbound slot of their own (`rate_limited` with `details.retry_after_ms` when busy), so they never hold more than one handler permit.

## Returning from GitHub

GitHub sends the browser back to `/setup/github/created` and `/setup/github/installed` with a navigation that starts on github.com. The controller's session cookie is `SameSite=Strict`, so a cross-site navigation carries no session and the server render of any signed-in page would send the person to the sign-in page, where a fresh sign-in is a new session that cannot spend a state bound to the old one. `sentinel-web` therefore answers a cross-site document navigation (`Sec-Fetch-Site: cross-site`, `Sec-Fetch-Dest: document`) to exactly these two paths with a small page that refreshes to the same path, carrying only the values the page reads (`code`, `state`, or `installation_id`, `setup_action`, `state`, each checked against the shape the page requires and re-encoded). That second request is started by sentinel-web's own document, so the cookie is sent and the page renders as the person who started the setup. A navigation that says it is same-origin or says nothing is never answered this way, so the refresh cannot loop; a browser too old to send fetch metadata keeps the sign-in redirect. The page then takes the code or state out of the address bar at once.

## Verification

- `crates/sentinel-github/src/manifest.rs` unit tests: reachability for every reason, the manifest's exact permissions (runner mode's two and guided migration's three included), events and URLs (active and inactive webhook), name length and state encoding, a conversion that never prints its secrets and refuses malformed ones. `app.rs` unit tests read runner mode's and migration's bits from one installation snapshot in both account kinds, and keep `permissions_valid` about the base set.
- `crates/sentinel-store/tests/migration.rs`: starting a migration refused naming exactly what the installations lack and accepted once every bit is there; the same three permissions in a personal namespace; an installation with the base set alone, where nothing base is refused and only the switch is off; a permission withdrawn through the installation webhook's own refresh path (`github_events::apply_installation`) closing the write gate at once with a `migration_permissions` audit row, and the switch closing it with `migration_off`; the App removed leaving the gate `unbound` and the switch unmovable; a non-administrator refused.
- `crates/sentinel-api/tests/migration.rs`: the two routes over loopback — what installations still lack, the `409` naming all three, acceptance once granted, idempotence and one `migration-mode-changed` audit row per change, a withdrawn permission visible through the route and refused by the gate at once, a personal namespace asked for the same three, a tenant with no installation refused `not_configured`, and a `runs:read` credential refused both routes.
- `crates/sentinel-store/tests/github_app.rs`: states single-use, expiring and bound to account, session and purpose; refusals audited and flood-bounded; the per-account bound and the purge; the App stored once, sealed (the canaries absent from the database file), opening only under its own column context; immutability triggers; rotation, `stale`, `reseal_all` and key ids; binding rules (organization installation never into a personal namespace, bound elsewhere refused, same tenant idempotent, non-administrator refused).
- `crates/sentinel-github/tests/fake_web.rs` (feature `fake`): the double's GitHub web pages in isolation — a posted manifest renders its confirm page, the confirm click returns to the manifest's `redirect_url` with a code and the state, the code converts once, a malformed, incomplete or oversized manifest is refused, an unknown confirm token is refused, the install page registers an installation or only requests one, and one idle connection never stalls another request.
- `web/test/browser/github-app.spec.ts`: the pages in a browser against a fake controller — the manifest posted to github.com after a step-up, the return through the refresh above, a replayed return refused, installing for an organization, and the refusals.
- Recorded with the previous web interface: the whole flow in a real browser against the double's web pages, which listen on `localhost` and so are another site than the `127.0.0.1` controller, as github.com is: step-up, the manifest posted to the organization's page, the confirm click, the return signed in (through the refresh above), the per-namespace install and binding, a request to install, another session's state refused, a replayed return refused, and a control showing the cookie is withheld from a cross-site navigation. Afterwards the App is in force in the controller process (the activation hook ran once, a webhook signed with the App's secret is accepted and one signed with another is not), the manifest the double received has exactly the permissions of the table above, and no canary is in the web process's output, any page, script or answer the browser received, its DOM, storage or cookies, an audit row or a database file. It does not cover expiry (the API test above does, without faking the clock), a state bound to another user or tenant (also API level), or anything about the real github.com.
- `crates/sentinel/src/service.rs` `the_activation_hook_logs_one_line_and_no_secret`: the hook the controller installs, run against a real conversion over HTTP with its log captured — one `github_app_activated` line carrying only the App's id and slug, and no canary anywhere in the capture. The real binary cannot be made to do this against a double (GitHub's origins are fixed), so the hook is the function under test.
- `crates/sentinel-api/tests/github_app.rs`, over loopback HTTP against `sentinel_github::fake` (manifest conversions, App installation reads and tokens, users and organization memberships): the whole flow with the App in force at once (a webhook signed with the new secret accepted, sign-in enabled, the activation hook called once); replayed, wrong, malformed, other-session, other-administrator and expired states refused uniformly, audited, and never sent to GitHub; a GitHub failure after the state was spent; non-administrator and missing step-up; installation binding for an organization owner, refusals for a member, another account, a foreign installation, an installation bound elsewhere, another person's state, a non-administrator, a platform administrator without a reason or step-up, and an organization installation into a personal namespace; a file configuration that keeps working and blocks one-click setup with `409`; a Tailscale-only and an unset `public_url`; and a canary scan of every answer's status line, headers and body, the audit log and the database files. The private-key canary is a run of the generated test key (`tests/support/github_app.rs`), with that key's `BEGIN PRIVATE KEY` marker also scanned and a positive control that the canaries are in what the double serves; `crates/sentinel/tests/github_app_e2e.rs` scans the real binary's log the same way.
