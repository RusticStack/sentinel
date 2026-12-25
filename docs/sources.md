# Sources: bindings, credentials and forge associations

A **repository** in Sentinel is a tenant-owned row. A **source binding** is
what makes that repository executable and fetchable: an administrator-approved
clone URL, the refs runs may use, the pipeline path, a credential reference,
and — optionally — the forge installation the repository belongs to. A
repository with no binding runs in manual mode: a dispatch names its own
remote and gets no credential.

The worker fetches a manual remote with its own process identity, outside
any job container, so the remote a client may name there is narrow: an
unauthenticated `https://host[:port]/path` in the same canonical grammar a
binding uses. `POST …/runs` on an unbound repository answers `400
invalid_request` ("invalid manual source remote") — after authorization, so
an outsider learns nothing — for a local path or `file://` URL (other
repositories, mirrors and workspaces on the worker host), `ssh://` or scp
syntax (the worker account's own SSH identity and configuration), `git://`,
plain `http://`, remote helpers (`ext::`) and userinfo. A bound repository's
dispatch must name exactly its binding.

**Manual destinations are public names.** Because the worker fetches an
unbound remote from inside the deployment's network, the host must also be a
public DNS name: an IP literal in any notation (`169.254.169.254`,
`2130706433`, `0x7f.0.0.1`), a bare hostname (`metadata`) and private-use
suffixes (`.local`, `.internal`, `.lan`, `.home`, `.corp`, `.localhost`, …)
are refused at admission with the same `invalid_request`. The worker applies
the policy itself, so a spec that bypassed the API meets it too: it resolves
the name, refuses it unless **every** address is globally routable (not
loopback, link-local, private, shared, multicast, reserved, or an IPv6 form
embedding one), and then pins Git's connection to exactly those addresses
(`http.curloptResolve`), so a second DNS answer cannot rebind the name after
the check. The option needs Git 2.37; an older or unreadable Git refuses
unbound remotes rather than fetch them unpinned. Only a successfully parsed
`git --version` is remembered for the life of the process; a probe that fails
or cannot be parsed refuses that remote and is retried for the next one, so a
transient failure never latches. The name is resolved by a `getent ahosts`
child (so `getent` must be on the worker's `PATH`; without it unbound remotes
are refused) with a cleared environment, in its own process group, under the
remaining checkout deadline capped at 15 seconds and a 256 KiB output cap. A
resolver that hangs, floods, exits non-zero or prints a line that is not an
address is killed and refused; no resolver thread or process outlives the
call. A deployment that really
needs an internal manual destination lists its exact authorities,
comma-separated, in `SENTINEL_MANUAL_DESTINATIONS` or as `manual_destinations`
(configuration key and `--manual-destinations` flag, which take precedence;
for example `https://git.corp.internal:8443`) for **both** the controller and
the worker; a listed authority skips the check and the pin. Every
refusal or failure of an unbound remote surfaces as one message ("the manual
remote was refused or could not be fetched") — never Git's own stderr — so
neither the policy nor the worker's network is an oracle. A bound
repository's verdicts keep Git's bounded excerpt. Independently, every Git
fetch that carries no source access runs with `protocol.allow=never` plus
only `https` and local paths (worker-local mirrors and tests use the
latter), no redirects and no credential helper, so even a spec that bypassed
the API could not reach `ssh`, `git://` or plain HTTP.

## Two transports, one authority

| | Generic binding | GitHub App association |
|---|---|---|
| Remote | `https://host[:port]/path` or `ssh://user@host[:port]/path` | `https://github.com/owner/repo.git` |
| Credential | `Public`, an HTTPS username/token, or an SSH deploy key | short-lived App installation token, `contents: read` |
| Trust | PEM roots (HTTPS) or `known_hosts` lines (SSH) | GitHub's public CA |
| Lifecycle | explicit bind/rotate/revoke with compare-and-set versions | App + installation lifecycle, checked live |

A generic remote's server must be approved by the deployment: transport, host and explicit port, with no userinfo, query
or fragment, named in `<data_dir>/source-destinations.json` or allowed by a platform administrator in the interface
(`POST /admin/source-destinations`, in force at once). A repository of the deployment's own GitHub App needs no entry. A run's spec can never substitute a
remote that is not the binding's exact URL, so neither pipeline YAML nor an
event can point a job at somebody else's server.

Refs are limited to `refs/heads/` and `refs/tags/`; a trailing `*` in an
allowed ref is a prefix match (`refs/tags/v*`). The bound ref on a run must be
allowed for the binding.

`allowed_refs` gates ref names and the pinned remote, not commits. A manual
dispatch on a bound repository names a revision and an optional ref; the ref,
when given, must be allowed, but nothing relates the revision to that ref's
tip, and the ref may be left out. The worker fetches the revision with the
binding's credential, so holding `RUN` on a bound repository is effectively
read access to any commit that credential can fetch by hash, whether or not a
ref is named (a caller who holds `RUN` could already submit a pipeline that
reads the checkout). Manual runs never receive secrets
([secrets](secrets.md#who-may-cause-a-delivery)). An ancestry check against
the ref tip would be bypassed by omitting the ref and would refuse reruns of
older commits, so none is made; enforcing it would be a separate,
compatibility-reviewed change that also requires a ref on bound dispatch.

## Credentials are sealed, delivered per attempt, and never persisted

The credential reference is **not** a run-spec field. It is sealed with the
key-outside-database mechanism ([sealed storage](sealed-storage.md), the same
`master.key` as [second-factor seeds](local-authentication.md)) and its associated data binds the ciphertext to
*(tenant, repository, version)*: a row copied to another repository or tenant
fails to open. The **version** advances on every bind, rotate and revoke, and
mutations are compare-and-set, so two administrators cannot silently overwrite
each other.

`admin key create` provisions `<data_dir>/master.key`; a deployment that
never binds a credential never needs it. A stolen database therefore yields no deploy token and no private key, and a
rotated credential's ciphertext is replaced, not appended to.

Delivery is scoped to one attempt:

1. The worker asks for the spec (`NeedSpec`) **after** its `Ack` is on the
   wire, so the attempt is acknowledged under a live lease.
2. The controller re-checks, in the database, that the attempt is held by
   that worker under its current fence, that the lease has not expired, that
   the job is preparing or running, that cancellation is not desired, and that
   the tenant and pool may still run it. Any failure is `NoSpec`.
3. The credential is opened and sent as a `Source` message ahead of the spec
   chunks, together with the event facts the spec's expressions may read —
   **protocol 3**. A worker below protocol 3 is served `NoSpec` instead:
   checking out a bound repository without its credential would either fail
   or, worse, succeed against a public mirror, and a worker that cannot decode
   the context must not misread it.

The token never reaches a URL, `.git/config`, the job environment or a log
line. Errors carry one bounded, control-character-free line of Git/SSH output
with the credential itself replaced before it can be interpolated.

## Checkout on the worker

The controller issues an access that expires 60 s after issue, and that
instant is on the controller's wall clock. A worker never compares it with its
own clock (a worker minutes ahead would otherwise drop the link on every bound
spec): on receipt it checks only the access's shape and restates the expiry as
`now + 12 min` on its own clock — one checkout deadline (`CHECKOUT_TIMEOUT`,
10 min) plus two minutes before the checkout starts — so the direct fallback
after a mirror lock wait or timeout still holds a valid access. The access
exists only in the attempt's in-memory context, bounded by the attempt's fence
and lease, and is never persisted or re-sent.

The restated wall-clock expiry can still be moved by a host clock step, so
receipt also stamps a **monotonic** `Instant` (`JobContext::source_valid_until`,
`now + 12 min`, worker-local and never on the wire). The checkout functions
(`checkout_mirrored`, `through_mirror`, `checkout_authorized`) take it: an access
whose instant has passed is refused with `source access expired` before the
workspace is initialised, the credential is opened, or any connection is made,
and every checkout deadline is capped by the validity that remains. This covers
the mirror attempt and the direct fallback after it, each of which re-checks
and re-caps. An unrepresentable instant is treated as already expired. The
controller's own wall-clock validation of the 60 s access is unchanged.

`checkout::checkout_authorized` validates the access object (expiry, exact
remote, allowed ref) before starting Git, then:

- **HTTPS with CA trust** writes the PEM roots to an owner-only file outside
  the workspace and passes `GIT_SSL_CAINFO`; an SSH transport additionally
  writes `known_hosts` and refuses unless it has one.
- **HTTPS credentials** use the askpass helper.
- **SSH deploy keys** write the private key `0600` and an `GIT_SSH` wrapper
  that pins `ssh -F /dev/null`, `BatchMode`, `IdentitiesOnly`,
  `StrictHostKeyChecking=yes` and `UserKnownHostsFile` to the bound trust, so
  nothing from the host's SSH configuration or agent is consulted.
- Git is pinned to a single protocol (`protocol.allow=never` plus exactly one
  of `protocol.https.allow=always` / `protocol.ssh.allow=always`), follow
  redirects are off, and the credential helper list is empty.

Everything the checkout installs lives in a sibling `*-askpass` directory
created `0700` and removed on every path, including failure. On the worker
the fetch itself usually runs against the repository's [local
mirror](mirrors.md) — the same access object authorizes it, fetched under
the mirror's serialized writer lock, with only the binding's allowed refs
ever becoming mirror refs. A checkout that asks for more than its pinned
commit ([`checkout.history`](pipeline-schema.md#job-keys)) fetches from the
remote itself, because a mirror holds whatever history its own fetches gave
it and would otherwise answer a `full` or `{depth}` checkout with less than
it asked for.

## Additional checkouts

A job may declare up to eight further repositories ([pipeline
schema](pipeline-schema.md#job-keys)), and each is authorized exactly as the
run's own is: a manual dispatch requires the acting principal to hold `RUN`
on every repository it names, in the same transaction that authorizes the
run's own, so naming a repository grants nothing. In the same database
transaction that checks the run's own binding, the controller resolves the
declaration's `repo` name **within the run's tenant** and refuses the whole
attempt — `NoSpec`, nothing fetched,
nothing recorded — when the tenant holds no such repository, when it has no
binding, when that binding's remote is outside the deployment's destination
allowlist, or when the checkout's `ref` is one the binding does not allow.
User YAML therefore cannot authorize a repository and cannot name a remote:
it names a repository the tenant already owns and a binding an administrator
already approved.

The revision is resolved once. The first attempt that needs a checkout's
commit asks its remote for that one ref (`git ls-remote` under a 30 s bound,
with the binding's credential installed exactly as a fetch installs it, in
an owner-only scratch directory removed on every path) and writes what it
found to the run's **source manifest** — `run_sources`, one row per job and
checkout, the run's own checkout first — together with the repository, the
destination, the ref and the history that was asked for. A row is written
once and is immutable, so every later attempt of that job, a rerun included,
is told the recorded commit and checks out exactly that. A revision the
remote no longer serves fails the attempt with "the run's recorded revision
… is no longer fetchable" rather than resolving the ref again, which is the
one substitution an exact rerun must never make.

That manifest is what answers what a run built: `GET /runs/{id}/sources`
lists every checkout of every job with its revision, and a rewrite of a
pipeline is not needed to read it back. The resolution and its delivery are
one atomic step: the manifest rows and the delivered accesses are written
under the same rechecked fence, so an attempt that lost its lease records and
receives nothing.

## GitHub App association

`<data_dir>/github-app.json` names the App and an absolute, owner-only PEM
key file:

```json
{"app_id": 1234, "private_key_file": "/etc/sentinel/github-app.pem"}
```

The App key is read at startup (and by `admin source`), never stored in
SQLite. For an associated repository, the controller:

1. `GET /app/installations/{id}` with a `RS256` JWT and requires the account
   is the one bound, the installation is not suspended, `checks: write` is
   present and `contents` is at least readable. Unchanged `lifecycle_version`
   is compared after the round trip, so a webhook observed in the meantime is
   never overwritten by a stale response.
2. `POST /app/installations/{id}/access_tokens` with `repository_ids` (the
   immutable numeric ID) and `permissions: {contents: read}` — explicitly
   narrowed, never inherited from the App.
3. `GET /repositories/{id}` **with that token** and requires the ID, the
   owner's account ID and the exact clone URL to match what was bound. After
   a rename that fails until the installation's refresh has followed it.

Only then is the spec released. Installation lifecycle is a local snapshot
refreshed from GitHub's API (`admin source refresh-installation`) and
invalidated by `admin source remove-installation`; a webhook is a hint
to refresh, never authority to revive an installation that was removed or
transferred.

The same access is what event resolution uses ([intake](intake.md)): before it
reads the pipeline from the bound remote, the controller mints the sealed
credential or the App token exactly as above, rechecks the binding's version
and lifecycle after any round trip, and then discards the credential with the
resolution's scratch directory. A generic repository's events never touch the
App, and a forge-associated one never falls back to a generic credential.

Every controller-side fetch — worker spec delivery, event resolution and ref
polling — rechecks the binding against the destination allowlist as it is
*now*, not only at bind time: narrowing `source-destinations.json` stops
resolution with `failed:destination_refused` and backs a poll off with the
same reason, before any credential is minted or remote contacted. A binding
that authorizes nothing any more — its tenant suspended, its installation
suspended or without the permissions it needs (`access_removed`), the binding
revoked (including a `repository` rename that revoked it) — is a typed answer
that settles or parks that one delivery or poll; it never fails a lane's pass
for other tenants. A credential rotation that commits between the lookup and
the issuance is retried under a fresh lookup (`retried:source_changed`), and
a store fault while issuing is transient (`retried:store_unavailable`);
only a sealed credential that cannot be opened is a permanent
`failed:source_unavailable`. Version and ciphertext are read in one statement.

## Repositories of a GitHub installation

A tenant administrator sees every repository GitHub shows the App and adds one, several, or all of them. An added
repository is a repository of the tenant with the name it has on GitHub (with a number after it when that name is taken),
every branch and tag allowed, and `.sentinel.yml` as its pipeline; the refs and the path can be changed. Nothing is
sealed for it: tokens are minted per use.

`follow` on the installation adds every repository, present and future, archived ones excepted. A repository without a
pipeline costs nothing but the look at each push, and gets no check.

One refresh per installation keeps its repositories in step, at once after a webhook and every five minutes without one.
GitHub's numeric id is the identity, so:

| On GitHub | Here |
|---|---|
| renamed | followed: new remote, and the new name unless a person chose another one or it is taken. Runs recorded before still run again |
| deleted, transferred, archived, or taken from the App | stops building at once; runs, secrets and settings stay |
| given back, unarchived, or moved to another installation of the same tenant | builds again, as the same repository |
| installation suspended | nothing of it builds until it is resumed |

A repository that a person removed here stays removed, also under `follow`, until a person adds it again. A tenant can
release an installation: its repositories stop building, another tenant may bind it, and they return if the first one binds
it again.

## The first pipeline

`GET /tenants/{slug}/repos/{name}/pipeline` reads the default branch and says whether the pipeline file is there and
compiles, with the line and the message if not. When it is missing it offers pipelines that fit the files in the root
directory, the last one any project. They name images by tag and ask for a worker with the `egress` label, since fetching
dependencies needs the network. Each is text to commit by hand, with a link to GitHub's page for the new file, and on
GitHub also a pull request, if the installation grants `contents` and `pull_requests` write
([GitHub App](github-app.md#the-runner-label-pull-request)).

## Merge groups

A GitHub **merge queue** does not run checks on a pull request's merge commit: it
builds its own group branch (`refs/heads/gh-readonly-queue/<base>/pr-<n>-<sha>`)
holding the queued pull requests merged onto the base branch tip, and asks for
the required checks on that branch's head through a `merge_group` event. The
same binding reads it — the group's commits live in the repository the binding
points at, so no separate transport, credential or trust exists for a queue:

- the **queue branch** and the head commit are what the run checks out, by that
  object id, so a base branch that moves afterwards changes nothing about what
  ran; the queue ref is recorded in the run's provenance, because no ref of the
  repository proves where the commit came from and ref polling cannot
  reconstruct it;
- the **base branch** is the delivery's ref, the branch whose policy the change
  targets and whose `allowed_refs` entry gates it — the queue branch never has
  to be listed in a binding, and cannot be;
- the binding must be an App association: a generic binding cannot prove a group
  came from the repository it reads (`failed:no_forge_association`), and a group
  whose head repository is no longer the bound one is refused
  (`ignored:merge_group_repository`);
- a `destroyed` action cancels the run the group produced rather than starting
  one ([intake](intake.md#merge-groups), [cancellation](cancellation.md)).

The worker needs nothing new: a merge-group run is an ordinary run of a pinned
commit with a ref name for its expression context, and the App token minted for
resolution is the same narrowed `contents: read` token a push uses.

## Workflow jobs

Runner mode ([plan 16.10](../plan.md#1610-github-actions-runner-mode), [GitHub App](github-app.md#runner-mode-permissions))
has no pipeline to resolve and no source to read: GitHub orchestrates the
workflow and Sentinel supplies the machine. What arrives through the same
signed webhook route is a `workflow_job` **delivery**, and what the binding
proves about it is only which tenant and repository the job belongs to:

- the delivery is attributed through the **bound installation**, exactly as a
  push is: a repository with no binding, or one bound through another
  installation, is answered `{"ignored": "unbound_repository"}` and nothing is
  stored, so tenant ownership is never inferred from the payload;
- it carries **no ref**: GitHub names the commit on the job itself, so the
  binding's `allowed_refs` gate nothing here and validation skips that check for
  exactly this event;
- the **labels** are the demand. `sentinel-<n>vcpu-ubuntu-2404` and
  `sentinel-<n>vcpu-ubuntu-2404-arm` name a class; a job whose label set names none of them is another runner's and is
  acknowledged (`{"ignored": "runner_label"}`) without a stored row, because a
  job meant for another runner must never start a Sentinel machine. A label set
  that names two of Sentinel's classes satisfies no one runner and is refused
  with its own reason;
- a class is only a **request**: what the deployment actually serves is its own
  configuration (`<data_dir>/runner-classes.json`,
  [configuration](configuration.md#runner-classes)), and a class it does not
  serve is refused visibly rather than quietly run elsewhere.

A repository therefore needs nothing new: the App association it already has is
what makes its jobs attributable, and workers with
`job_network = "egress"` and a runner image serve them, because a runner talks to GitHub
([intake](intake.md#runner-mode-jobs)).

## What Sentinel writes to a repository

Two pull requests, each asked for by a tenant administrator and each on a branch of its own: the
[runner label change](workflow-analysis.md#the-pull-request) on `sentinel/runner-labels` and the
[first pipeline](#the-first-pipeline) on `sentinel/first-pipeline`. A branch that holds someone else's commit is refused, not
overwritten. The binding authorizes it as it authorizes reading: the repository
must be bound through a live installation, and what that installation grants is read from its last
snapshot in the transaction that records the write
([GitHub App](github-app.md#the-runner-label-pull-request)). The tokens this page's read paths mint
stay narrowed to `contents: read`.

## Commands

These host-local commands are authorized by holding the database file, not by `--actor`, which is only the attribution recorded in the audit trail; adding an actor check expecting it to gate access would not change who can run them. Tenant administrators do all of this through the [API](api.md#routes) and the interface, with the controller running.

```sh
# A tenant-owned repository row, then its binding
sentinel admin source create --data-dir "$DATA" --actor usr_... \
  --tenant tnt_... --name app
printf '%s' '{"binding":{"remote":"https://git.example:8443/team/repo.git",
  "allowed_refs":["refs/heads/main"],"pipeline_path":".sentinel.yml",
  "trust":"<pem>"},"credential":{"Https":{"username":"deploy","secret":"..."}},
  "forge":null}' | sentinel admin source bind --data-dir "$DATA" \
  --actor usr_... --repo rep_... --expected 0
sentinel admin source show   --data-dir "$DATA" --actor usr_... --repo rep_...
sentinel admin source revoke --data-dir "$DATA" --actor usr_... --repo rep_... --expected 1

# The repository's intake hook secret (shown once; rotates on the next call)
sentinel admin source hook-token --data-dir "$DATA" --actor usr_... --repo rep_...
sentinel admin source hook-token --data-dir "$DATA" --actor usr_... --repo rep_... --revoke

# Opt-in ref polling; the first poll records a baseline and admits nothing
sentinel admin source poll --data-dir "$DATA" --actor usr_... --repo rep_... \
  --interval 60s --refs 'refs/heads/main,refs/tags/v*'
sentinel admin source poll --data-dir "$DATA" --actor usr_... --repo rep_... --disable

# GitHub App lifecycle (platform administration)
sentinel admin source refresh-installation --data-dir "$DATA" --actor usr_... \
  --external-id 12345678 --expected 0
sentinel admin source bind-installation   --data-dir "$DATA" --actor usr_... \
  --installation ins_... --tenant tnt_...
# Release an installation so another tenant can bind it
sentinel admin source unbind-installation --data-dir "$DATA" --actor usr_... \
  --installation ins_...
sentinel admin source remove-installation --data-dir "$DATA" --actor usr_... \
  --installation ins_...
# Make an organization tenant GitHub-backed (members = whoever GitHub confirms
# for their linked account), or app-managed again with --off
sentinel admin source github-backing --data-dir "$DATA" --actor usr_... \
  --tenant tnt_... [--off]
```

A tenant whose installation is a GitHub **organization** can be made
GitHub-backed: its members and their per-repository access then come from
GitHub rather than from invitations
([GitHub sign-in](github-sign-in.md#github-backed-organizations)). That needs
the organization permission **Members: read** on the App and the
`organization`, `membership`, `member` and `team` webhook events.

`sentinel admin intake list --data-dir "$DATA" --repo rep_… [--state …]` shows
the newest event deliveries and `admin intake purge --older-than 7d` retires
settled ones ([intake](intake.md)). The `post-receive` hook and its relay live
in `examples/hooks/`, and `admin source poll` opts a bound repository into
`git ls-remote` observation where no hook can be installed
([intake](intake.md#ref-polling)). A GitHub App installation is bound with
`admin source bind-installation`; its webhook secret is the operator's to set
in `<data_dir>/github-webhook.json`.

`show` reports the binding, version, revocation and forge association —
metadata only, never credential material. `bind` reads its JSON from standard
input; there is no argument form that would put a deploy token in the process
list or shell history. The CLI runs on the controller's own host, so its
authority is the same filesystem access that already lets an operator open the
database: `--actor` names the account the audit attributes the change to, and
it is recorded verbatim, not re-authorized. The store also carries a
credentialed path (`Authority::credential`) that rechecks administration of
*that* tenant through the live authorization layer; the store tests exercise
both.

Deploy credentials must be provisioned **read-only** at the Git provider.
Sentinel stores and delivers them, and cannot make a write-capable token safe.

## Compatibility

Migration 017 adds `source_bindings` and `source_audit` and extends
`installations`; migration 018 adds `source_intake_tokens` and
`webhook_deliveries` ([intake](intake.md)); migration 019 adds the resolved
delivery states and per-run provenance ([intake](intake.md)); migration 66 adds
`merge_deliveries` and `run_provenance.group_ref` for merge-queue groups
([merge groups](#merge-groups)). Repositories
stay unbound until bound. Protocol 2 adds the `Source` message and protocol 3
the event context; a worker below protocol 3 is served `NoSpec`. Intake uses
`POST /api/v1/hooks/github` and `POST /api/v1/intake/{repo}`. See
[compatibility](compatibility.md).

## Verification

- `crates/sentinel-store/tests/sources.rs`: binding without a forge row;
  sealed ciphertext unusable from another repository/tenant; rotation and
  revocation with compare-and-set; ref and destination policy; installation
  lifecycle including suspension, transfer and deletion; migration from
  version 16 preserving repositories with no invented binding.
- `crates/sentinel-store/tests/intake.rs`: hook secrets and the delivery
  lifecycle ([intake](intake.md#verification)).
- `crates/sentinel-worker/tests/checkout.rs`: a private HTTPS checkout against
  a loopback server with CA trust, a rotated credential and a removed CA, with
  no credential file left behind; a real `sshd` deployment-key checkout with
  pinned host trust and a refused wrong host, both proving the private
  directory is removed and the key never reaches `.git/config`.
- `crates/sentinel-worker/tests/checkout.rs` and `tests/mirror.rs`: a
  monotonically expired access is refused on the direct, mirrored and mirror
  fallback routes before any file, credential or connection (a loopback
  listener sees no connection), and a remaining validity of seconds caps a
  60 s checkout or fallback deadline against a remote that never answers.
- `crates/sentinel-link/tests/source_delivery.rs`: a bound source reaches a
  protocol-2 worker with its credential only after acknowledgement, its
  validity restated on the worker's clock to cover a whole checkout, and a
  protocol-1 worker receives `NoSpec` rather than running without it.
- `crates/sentinel-store/tests/sources.rs`, `crates/sentinel-protocol`
  (`source.rs` unit tests) and `crates/sentinel-git/tests/manual_destination.rs`:
  manual remotes naming IP literals, bare hostnames or private suffixes are
  refused at admission and at the worker with one message; address
  classification, Git version parsing and the unreadable-`HOME` guarantee are
  unit tested, as are the version-probe cache (fail then succeed), strict
  `getent ahosts` parsing, helper-injected resolution and a hung or flooding
  resolver that is killed with no thread or process left behind.
- `crates/sentinel-github` unit tests: installation identity, account type,
  suspension, permission validity, a read-only scoped token, lifetime bounds
  and redacted debug output.
