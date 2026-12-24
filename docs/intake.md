# Event intake: ref updates, webhooks and durable resolution

A run starts three ways: a person or agent dispatches a pinned pipeline through
the [API](api.md), a repository tells Sentinel that something changed, or a
stored schedule's occurrence comes due ([schedules](schedules.md)). This
document is the second path. Intake is deliberately small: authenticate, bound,
store, acknowledge, and let a bounded lane resolve off the request path. No
route starts a container, fetches a pipeline or waits for a run.

Resolution has two phases, both on the same lane. **Validation** re-checks the
source binding and ref and settles the delivery as `ready`. **Dispatch** then
resolves the pipeline from the authorized repository at the policy-selected
pinned revision through Git, asks the compiled pipeline whether it admits the
event, and creates one immutable run — or settles an explicit outcome, which
becomes a GitHub Check when the repository is forge-associated
([checks](checks.md)).

## Two authenticated shapes, one store

| | Generic ref update | GitHub webhook |
|---|---|---|
| Route | `POST /api/v1/intake/{repo}` | `POST /api/v1/hooks/github` |
| Credential | per-repository hook secret (`Authorization: Bearer sentinel_hook_…`) | App webhook secret (HMAC-SHA256 over the raw body in `X-Hub-Signature-256`) |
| Identity | the relay's own stable delivery ID | `X-GitHub-Delivery` |
| Event | one ref transition (always `ref_update`) | `X-GitHub-Event` (`push`, `pull_request`, `merge_group`, `workflow_job`; control events below) |
| Body limit | 64 KiB | 4 MiB |
| Enabled by | a bound source and an issued hook secret | `<data_dir>/github-webhook.json`; without it the route is `not_found` |

Both paths end in the same row: tenant-owned, deduplicated on
*(repository, provider, delivery ID)*, acknowledged with `202` only after the
writer transaction commits. A redelivery with identical terms is
`{"duplicate": true}` with the original record ID; the same identity with
different terms is `conflict`.

Each row also records how it was authenticated (`webhook_deliveries.authentication`,
migration 58): `2` when the GitHub signature verified, `1` when the hook secret
was presented, `0` for a transition the controller observed itself by polling.
The adapter that checked the credential names the level; nothing later can change
it. It decides one thing downstream: only a run from a delivery at level 1 or 2
may receive secrets ([secrets](secrets.md#who-may-cause-a-delivery)).

`POST /api/v1/intake/{repo}` body:

```json
{
  "delivery_id": "8f3e…",
  "ref": "refs/heads/main",
  "old_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "new_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
```

`ref` must be a full `refs/…` name, and both object IDs are 40- or 64-digit
lower-case hex. An all-zero `new_sha` is a deletion: accepted and stored like
any other transition, then resolved as `ignored:ref_deleted`.

A GitHub `push` keeps only the fields intake needs (installation ID, immutable
repository ID, ref, before/after). The delivery is attributed to the repository
of the *bound* App installation — the payload cannot name a tenant, and an
unbound repository is answered `200 {"ignored": "unbound_repository"}` so
GitHub does not retry it. Events this build does not handle at all are
acknowledged the same way: `{"ignored": "unsupported_event"}`.

### Control events

Further signed events — `check_run`/`check_suite` rerequests,
`installation`, `installation_repositories` and `repository` lifecycle changes,
and the membership events `organization` (`member_added`, `member_removed`),
`membership`, `member` and `team` that keep a GitHub-backed organization's
members in sync ([GitHub sign-in](github-sign-in.md#github-backed-organizations))
— are **control**, not intake: they keep only bounded identifiers, are
receipted in `github_events` by delivery ID and content digest (a replay
replays the recorded outcome; a changed body is a `conflict`), and answer
`200 {"controlled": <outcome>}`. What they do — rerequest handling, revocation
and the durable refresh lane — is the reconcile contract in
[checks](checks.md#rerequests-and-lifecycle-reconciliation).

### Merge groups

`merge_group` events are intake for the two actions GitHub sends: `checks_requested`,
when the merge queue builds a group out of queued pull requests and asks for its
checks, and `destroyed`, when it discards one (`merged`, `dequeued` or
`invalidated`, its reason recorded with the terms). Any other action is answered
`200 {"ignored": "merge_group_action"}` without a stored row, and an unbound
repository is `{"ignored": "unbound_repository"}` like any other event; a
payload whose queue branch is not a `refs/heads/` ref, or whose commits are not
object ids, is `400 invalid_request`. `destroyed` is accepted because it is what
cancels the run the group produced.

The delivery records the **base branch** as its ref (`refs/heads/<base.ref>`,
whose required checks the group is asked to satisfy), with the base commit as
its old revision and the group's head commit as its new one, and its terms
(`merge_deliveries`, migration 66) beside it: the action, the queue branch, the
head and base commits GitHub states, the head repository, and — for `destroyed` —
GitHub's reason. The terms are immutable and leave with the delivery; they are
what a redelivery, a cancellation and the run's provenance are decided from.

Trust is decided from those facts:

- the group's commits live in the binding's own repository, so a binding that now
  points at another repository cannot read them: that is
  `ignored:merge_group_repository`, and a binding without an App association is
  `failed:no_forge_association`, exactly as for a pull request;
- the run is read at the **head commit GitHub states**, never at a branch head,
  and the pipeline comes from that same revision;
- the binding's `allowed_refs` gate the base branch, not the queue branch: GitHub
  names the queue and no operator should have to list it. Validation therefore
  skips the ref check for exactly this event class and nothing else;
- a head commit the repository does not have is a transient fetch fault like any
  other, so it retries under the same bounded attempt budget and then settles
  `failed:resolution_attempts` — with a completed check, so the queue is never
  left waiting on a delivery that will not resolve;
- a `destroyed` group cancels the run the group produced and closes every delivery
  of it still waiting, in one transaction (below).

### Pull requests

`pull_request` events are intake for the three actions that mean new work:
`opened`, `synchronize`, `reopened`. Every other action (labels, reviews,
closing) is answered `200 {"ignored": "pr_action"}` without a stored row.

The delivery records what Git refs cannot prove: its ref is the **base**
branch (`refs/heads/<base.ref>`, the branch whose policy the change targets).
The head branch, head repository, head tip, base tip and the merge commit the
payload claims are stored beside it (`pr_deliveries`, migration 19), so fork
provenance is a fact on record rather than an inference.

Trust is decided from those facts, and only those facts:

- the head repository must be the repository the binding points at; a
  different head repository is `ignored:fork_pr` — hostile fork execution is never a
  default;
- an App association is required: a pull request for a repository bound
  without one is `failed:no_forge_association`;
- the payload's `merge_commit_sha` is a hint, never authority — GitHub may not
  have recomputed it when the event fires, and it can name a merge built for
  an *older* head. Resolution fetches the live `refs/pull/<n>/merge` ref and
  requires the commit it names to list the delivered head among its parents;
  an absent or still-stale ref is `merge_pending` and retried under the same
  attempt budget as a fetch fault, and a merge that never materialises
  settles `ignored:merge_unavailable`;
- the run checks out the **verified tested merge** and reads the pipeline
  from that same revision, so what runs is exactly what was proposed for the
  base branch — and provenance records the verified merge commit, not the
  payload's claim.

### Runner mode jobs

A `workflow_job` event is **intake**, not control: signed, deduplicated on
`X-GitHub-Delivery`, attributed through the bound installation, audited and
resolved by the same lane, with no pipeline and no remote work (a runner-mode
delivery never fetches anything). Three of its activities are acted on —
`queued`, `in_progress` and `completed`; any other is answered
`200 {"ignored": "runner_action"}` without a stored row, a job whose labels name
no Sentinel class is `{"ignored": "runner_label"}`, and an unbound repository is
`{"ignored": "unbound_repository"}` like every other event.

Ingest stores the delivery with its **terms** (`runner_deliveries`, migration
67): the activity, GitHub's job and run ids, the label set its `runs-on:` asked
for, and the runner and conclusion the later activities state. The delivery
carries no ref — the job names its own commit — so validation settles it `ready`
without the ref checks and resolution hands it to the runner branch instead of
the pipeline branch.

Resolution keeps **one row per GitHub job** (`runner_jobs`, keyed by the
repository and GitHub's job id), so duplicates and reordered deliveries cannot
create a second job or move one backwards:

| Delivery | What it does |
|---|---|
| `queued` | One durable job of the class its label names, `state_code` 0. The same job delivered again under another delivery id does nothing; a later `queued` for a job already past that state does nothing |
| `in_progress` | `state_code` 1 and the runner GitHub assigned; the start stamp is the first sighting |
| `completed` | `state_code` 2, the conclusion and the completion stamp; a start never seen stays absent, never zero |

A **refusal** is a decision, settled with its reason and one `source_audit` row,
never retried: the tenant's runner mode is off (`failed:runner_mode_off`), the
installation no longer grants what runner mode needs
(`failed:runner_permissions` — checked from the last installation snapshot, so a
withdrawn permission stops the flow without asking GitHub), the repository is
bound through no live installation (`failed:runner_no_installation`), the
deployment does not serve the class (`failed:runner_class_unavailable`), or the
label set names two classes (`failed:runner_labels_conflict`). Only a `queued`
job is judged by the tenant's switch and permissions: `in_progress` and
`completed` record what GitHub did with a job Sentinel already has.

A job of a fork pull request is judged before any of that: without the tenant's opt-in it is refused
`failed:runner_fork_pr`, and with it the job is demand only for a pool marked as the hostile-fork pool
([runner mode](runner-mode.md#fork-pull-requests)), so it is never placed beside trusted work.

A delivery that produced a job settles **`ignored:runner_job`**: GitHub runs
that job itself, so the delivery dispatches no run of Sentinel's own —
`dispatched` means having one, which the store's check enforces — and nothing is
owed. A runner-mode delivery publishes **no Sentinel check at all**, because
GitHub reports the job under the workflow's own name. Admission, retention and
purging are the same as for every other delivery; the job rows are not, because
they are what provisioning works from ([sources](sources.md#workflow-jobs),
[GitHub App](github-app.md#runner-mode-permissions)).

### Demand, provisioning and reconciliation

A queued job is a unit of **demand**, not a job waiting for one machine. GitHub
assigns it to whichever idle runner matches its labels, so Sentinel counts what
is queued per label set and leases capacity for each unit that no live runner
already covers (`runner_jobs_queued` and `runner_leases_live`, one partial index
probe each). A lease is placed for the label set, never for the job that caused
it; the `in_progress` delivery names the runner Sentinel registered, and that is
what binds a job to its lease — `completed` ends it.

A worker is leased capacity for **one** ephemeral runner of a class it serves,
and it serves a class only by naming that class's label in its profile: what a
machine can run is the machine's statement, never the controller's guess. A
lease holds the class's CPU and memory (`dispatch::free_capacity` subtracts it
beside the attempts), so a runner and a pipeline job never both claim the same
room. Placement runs in rounds across the free workers of the pool, so a burst
of queued jobs spreads over the fleet before any machine takes a second one, and
a deployment of one worker still fills that worker's room within the same pass.

At lease the controller asks the App for the runner's just-in-time
configuration — `generate-jitconfig` against the organization, in the runner
group the deployment states, or against the repository for a personal namespace
— and stores it sealed under a context that binds the tenant, the repository and
the lease. It is delivered once: the frame is the worker protocol's sensitive
class (its encode buffer is wiped after the write), and the same statement that
returns the bytes to the delivery clears them, so a second reader, a retried
frame or a copy of the database finds nothing. Nothing logs it and nothing puts
it in a row that a reader could unseal without the master key.

Three sweeps make the fleet self-correcting, and each is bounded by a setting:

- **offer lapsed** — no answer within five seconds; the capacity returns to the
  queue and the worker is told to stop the lease it may have kept.
- **idle bound** (`idle_ms`, 120 s by default) — a runner no job took by then is
  released, its registration removed at GitHub (`DELETE .../actions/runners/{id}`,
  where "already gone" is the state we wanted, because an ephemeral runner
  de-registers itself after its job) and its worker told to stop.
- **session lost or worker revoked** — every lease that worker held is released
  at once, and the registrations go through the same removal sweep.

**Reconciliation** covers what events cannot. Every `reconcile_ms` (60 s by
default) the controller reads GitHub's own queue for the repositories whose
bindings have runner mode on — `GET .../actions/runs?status=queued` and each
run's `jobs?filter=queued` — and records as demand any queued job whose labels
name a class the deployment serves and that no delivery announced. The pass is
bounded to 8 repositories per interval and 5 runs of each, in a stable order
that continues after the last repository it read, so a larger deployment is
covered over successive passes rather than by one unbounded burst of requests.
A lost event is therefore recovered within the interval plus one pass.

**Why webhooks plus reconciliation, and not GitHub's scale-set protocol.**
Decided by measurement on 2026-11-19 (recording host: this deployment's build
machine, x86_64, debug build; GitHub is the recorded fake on loopback, one
worker, one repository, 50 and 20 samples):

| Path | Measure | Result |
|---|---|---|
| `queued` delivery → offer in a worker's hands | p50, p95, max over 50 events | 1.19 ms, 597 ms, 991 ms (bounded above by the one-second provisioning pass) |
| lost `queued` event → recorded as demand | p50, p95, max over 20 events, `reconcile_ms` = 1 s | 1.05 s, 1.14 s, 1.22 s (the interval plus 50–220 ms of pass) |
| one repository's queue read (the pass's GitHub calls) | p50, p95 over 20 reads | 88 ms, 92 ms |

The webhook path already answers in single-digit milliseconds at the median, and
the only thing reconciliation adds to a *lost* event is the interval an operator
chose: at the shipped defaults one repository's read is well under a second of a
sixty-second budget. The scale-set protocol would need a new authenticated HTTP
surface and its own session loop, plus a registration round trip per queued job,
to remove that wait — which is what GitHub's own guidance reserves for volumes
where webhooks alone cannot keep up. Sentinel's own gate is a bounded recovery,
not a tight one, so it takes the smaller surface and says the bound out loud. The
measurement harness is `demand_source_numbers` in
`crates/sentinel-link/tests/runner_mode.rs` (`--ignored`), so the numbers can be
re-taken on a verification host rather than trusted from this table.

What this path does not do is decide a *class*: `runner-classes.json` states the
classes the deployment serves, and a job of any other class is refused at intake
before it becomes demand ([configuration](configuration.md#runner-classes)).

The gate this work is held to, as tests in
`crates/sentinel-link/tests/runner_mode.rs` and
`crates/sentinel-store/tests/runner_provision.rs`: a burst of queued jobs gets
one runner each (`a_burst_of_queued_jobs_gets_one_runner_each`, and the store's
`one_burst_spreads_over_the_fleet_before_any_machine_takes_two`); a lost event is
recovered within the reconciliation bound
(`a_lost_queued_event_is_recovered_by_reconciliation`); no runner outlives its
bound idle (`an_idle_runner_is_stopped_and_de_registered_at_its_bound`).

## Hook secrets

One active secret per repository, digest-only in `source_intake_tokens`
(BLAKE3), scoped to that repository: presenting a valid secret to another
repository's route is a 401, never a 403 that would confirm a relationship.
The secret is shown exactly once:

```sh
sentinel admin source hook-token --data-dir "$DATA" --repo rep_… > hook.secret
sentinel admin source hook-token --data-dir "$DATA" --repo rep_… --revoke
```

Issuing rotates in one transaction: the previous secret stops working the
moment it commits. Revoking the source binding (`admin source revoke`) deletes
the secret in the same transaction — a revoked repository receives nothing.

The secret is a bearer credential. Send it over TLS (the API itself speaks
plain HTTP behind the operator's reverse proxy) or over loopback.

A hook-secret delivery (authentication level 1) is trusted as presented: its
ref and revisions are stored as sent, and intake does not check that the new
revision is the remote's advertised tip of that ref (only
[ref polling](#ref-polling) reads the real tip). The secret therefore carries
the authority to start a run, with the protected cache scope and bound
[secrets](secrets.md#who-may-cause-a-delivery), for any commit that exists on
the remote, under any ref the binding allows. Keep it in a server-side hook,
not in a client. A per-delivery tip check would add a `git ls-remote` round
trip to every delivery and turn a push that races its follow-up into an
ignored delivery, so none is made; the signed GitHub path trusts the signed
payload's ref and revision in the same way.

## The post-receive hook and relay

`examples/hooks/post-receive` is a POSIX `sh` hook plus a `--flush` mode for a
cron/systemd timer. It never resolves a pipeline and never waits for CI:

- each `git push` line (`<old> <new> <ref>`) becomes one spooled file named by
  its delivery ID, written before the first attempt, so a retry is deduplicated
  by the controller and a replayed push cannot become a second run;
- delivery IDs sort by creation time (seconds, nanoseconds where `date`
  has `%N`, the hook's own sequence within one push, then randomness) and
  the hook globs in byte order, so the spool is always delivered **oldest
  first**: the hook spools the push's events behind anything already waiting
  and delivers the whole spool in order, and a transient failure stops the
  pass rather than letting newer events overtake it;
- a bounded `curl` (10 s, two retries) delivers each event; on failure the
  event stays in the spool and the push's stderr says so. The hook secret
  reaches curl as a config line on its standard input, never in its
  arguments, so it does not show in `ps` or `/proc/<pid>/cmdline`;
- `429` (the admission bound, a full writer queue, an ambiguous write) and
  `408` are the controller asking for a retry: the event stays spooled;
- `--flush` retries spooled events in the same order, files permanent
  refusals (other 4xx) under `failed/` with the HTTP status, counts attempts
  and moves an event to `failed/` after `SENTINEL_FLUSH_ATTEMPTS`;
- a full spool (`SENTINEL_SPOOL_MAX`) refuses new events loudly instead of
  growing without bound.

```sh
install -m 0755 examples/hooks/post-receive /srv/git/app.git/hooks/post-receive
install -m 0600 examples/hooks/sentinel-hook.env.example /srv/git/app.git/hooks/sentinel-hook.env
# edit the URL and the secret, then a systemd timer or cron runs:
/srv/git/app.git/hooks/post-receive --flush
```

Uploading the hook to a host is an administrator's decision; Sentinel does not
install hooks into repositories. Providers with their own webhooks (Gitea,
Forgejo, GitLab) translate into the same generic route; native payloads are not
accepted here.

## Ref polling

Repositories whose forge has no delivery mechanism — or where installing a
hook is not an option — can opt into bounded `git ls-remote` polling:

```sh
sentinel admin source poll --actor usr_… --repo rep_… \
    --interval 60s --refs 'refs/heads/main,refs/tags/v*'
```

The configuration is tenant-owned and requires a live binding: the remote,
credential and trust the poll uses are exactly the binding's, issued per poll
the same way resolution issues them. Ref selectors follow the binding's own
rules — exact refs under `refs/heads/` or `refs/tags/`, or one trailing
wildcard. Polling refs outside the binding's `allowed_refs` is permitted, but
the deliveries it produces settle `failed:ref_not_allowed`, exactly as a hook
reporting the same refs would.

**Initial discovery records a baseline and admits nothing**: enabling polling
never replays history. From then on, each advertisement is diffed against the
durable cursor and every transition becomes an ordinary `poll`-provider
`ref_update` delivery through the same `accept` a hook uses — validation,
dedup, `no_trigger` matching, resolution, dispatch, provenance and Checks are
unchanged:

- a ref that moved (including a force-push or a rewind) admits `old → new`;
- a newly advertised ref admits `zero → new`;
- a ref that disappeared admits `old → zero`, which resolves to
  `ignored:ref_deleted`;
- an annotated tag is tracked by its tag object id with the peeled commit
  recorded alongside — retagging is a move, and resolution peels the tag to
  its commit for checkout exactly as a hook-reported tag does.

The cursor and the deliveries it produced commit in one transaction, and a
transition's delivery ID is the digest of `(ref, old, new)` **and the cursor
state it moves** (the delivery that last moved the cursor, and when; the
admission time for a ref with no cursor): replaying an advertisement against
the same cursor is a no-op, while a legitimate repeat of a transition —
`A→B`, force-reverted `B→A`, re-pushed `A→B` — is a new delivery and is
built again. Nothing is acknowledged from memory.

A polled delivery is recorded as observed, not authenticated, so a run it
creates never receives secrets; deliver the event through the forge webhook or
the repository's hook when the pipeline needs them.

**Budgets.** Each `ls-remote` runs under the same discipline as every Git
call — no prompts, no host configuration, a process group with a deadline
(20 s by default), credential helper files that exist only for the call, and
bounded, redacted diagnostics. Its output is byte- and count-capped (4,096
refs); a remote answering more is a bounded refusal, not a truncation. The
lane polls at most 8 due repositories at once on a 250 ms tick, two of one
tenant and with no fan-out per ref, so a slow or hostile remote consumes only
its own schedule. Intervals run 10 s–24 h; a stable per-repository jitter of up to a
quarter of the interval, derived from the repository ID, keeps same-interval
repositories from synchronizing, including after a restart, since the
schedule is durable. A failed poll records `failures` and `last_error` (at
most 256 bytes, cut on a character boundary) and backs off exponentially
from the interval to a 15-minute ceiling; the next success clears it. The
same back-off parks a repository whose tenant is suspended
(`tenant_suspended`), whose installation no longer grants access
(`access_removed`) or whose remote the destination policy no longer approves
(`destination_refused`) — its configuration is kept for when that changes —
and a repository whose poll hits a store fault. No repository can stay first
in every pass: a pass never fails on one configuration, and a panic in a
poll costs that repository a back-off, not the lane.

**Lifecycle.** `admin source show` reports the configuration and schedule;
`admin source poll --repo rep_… --disable` removes it. Rebinding (a possibly
different remote) and changing the ref selection both rebuild the baseline —
stale cursors cannot fabricate deletions — and revoking the binding removes
the configuration outright; a configuration that outlives its binding is
dropped the next time the lane sees it, never polled again.

**What polling is not.** An advertisement is a point-in-time snapshot: a push
that lands and is superseded between polls is never observed, so polling is
not an every-push guarantee and it is not the scheduler's dispatch clock —
the intake lane remains the only clock that turns deliveries into runs. Where
a forge can deliver events, prefer them for latency; polling exists so bound
repositories without one still get observed. Its cost is its own lane's and
shows up as `poll_observed` / `poll_failed` log events, measurable
independently of the intake lane.

## Resolution

The lane is one thread that validates and hands out due deliveries, oldest
first, to eight workers that resolve them. A tenant holds at most two workers
and a repository one, so a remote that never answers keeps its own tenant's
deliveries waiting and nobody else's, and a stream is resolved in order. The
lane is woken immediately by an accepted delivery or a finished one and
otherwise by a 250 ms tick. An idle tick is two index-backed reads (the `deliveries_open` index,
migration 33) and no write: the writer — and the commit that wakes every
parked run watch — is taken only when a pending delivery is due. Faults are
isolated per delivery: one whose resolution hits a store fault is parked
under its own retry schedule (`retried:store_fault`, same attempt budget) and
the pass continues, so one delivery can never hold every other tenant's work
behind it. A panic is contained the same way (`retried:resolver_panicked`), and
an attempt is counted before its remote work begins, so a delivery that ends the
process is retried on the same schedule and settled with its budget. Each validation runs under its own savepoint, so a constraint or
decode failure from SQLite while resolving or settling one delivery undoes only
that delivery's writes and parks it the same way; a busy, full or failing
database still fails the pass. Only a store that cannot even record that backs
the lane off, from 1 s to 30 s.

**Phase one, validation**, runs inside one writer transaction against the
binding **as it is now**:

| Outcome | Meaning |
|---|---|
| `ready` | The binding is active, the ref is allowed and the revision is not a deletion. |
| `ignored:ref_deleted` | A deletion or an event with no ref: understood, deliberately not a trigger. |
| `failed:binding_revoked` | The binding was revoked between acceptance and resolution. |
| `failed:tenant_suspended` | The repository's tenant was suspended. A store fault while checking is retried, never read as a suspension. |
| `failed:ref_not_allowed` | The binding no longer allows this ref. |

**Phase two, dispatch**, takes each ready delivery through bounded remote work
with no writer held — mint the source access (sealed credential, or a GitHub
App installation token rechecked against the binding's version afterwards),
read the pipeline file at the pinned revision, compile it, match the policy —
and ends in one short transaction. The pipeline file is read through Git at:

- the pushed revision for a branch or tag event (an annotated tag is peeled to
  its commit, which is what runs);
- the tested merge for a pull request.

The compiled `on:` policy decides whether the event is one this pipeline wants
(see the [pipeline schema](pipeline-schema.md)); a mismatch is
`ignored:no_trigger`, not an error.

| Outcome | Meaning |
|---|---|
| `dispatched:<run>` | One immutable run was created from the compiled pipeline at the exact revision. |
| `ignored:duplicate` | This ref transition was already dispatched. |
| `ignored:merge_group_duplicate` | The merge group already has its delivery (or a run): one group is one run, whichever copy resolves first. |
| `ignored:merge_group_destroyed`, `ignored:merge_group_merged` | The group was destroyed: its run was cancelled, or it never ran. The destroyed delivery settles with the first and the deliveries it overtook with the second. |
| `ignored:merge_group_repository` | The group's head repository is no longer the bound one. |
| `ignored:superseded` | The repository already moved past this push: the newest dispatched transition starts where it ended, or (for a branch) its revision is in the newest dispatched revision's history. |
| `failed:tenant_suspended`, `failed:binding_revoked`, `failed:access_removed` | The binding authorizes nothing any more: the tenant is suspended, the binding revoked (including a `repository` rename revoking an App binding), or the App installation suspended, deleted or without the permissions it needs. |
| `failed:destination_refused` | The deployment's `source-destinations.json` no longer approves the binding's remote; nothing was fetched. |
| `ignored:no_trigger` | The pipeline at that revision does not declare this event or ref. |
| `ignored:fork_pr`, `ignored:merge_unavailable` | Pull-request trust refusals (above). |
| `failed:merge_group_terms` | A `merge_group` delivery arrived without its recorded terms — it cannot be resolved and is refused rather than run. |
| `failed:no_pipeline` | The bound pipeline path does not exist at the revision. |
| `failed:pipeline_invalid` | It exists but does not load, decode or compile; the error, with its line where it has one, is in the check's summary and the `intake_settled` log line. |
| `failed:image_unpinned` | A job's image is not digest-pinned; execution admission does not resolve tags. Of several matching pipelines only the refused ones do not run: the delivery is dispatched with reason `pipelines_refused`, and one failed check names them. |
| `failed:no_forge_association`, `failed:pr_metadata` | A pull request arrived without the association or terms that prove it. |
| `failed:source_unavailable` | No usable credential exists for the binding. |
| `retried:source_unreachable`, `retried:github_unavailable` | A transient fetch or provider fault; the delivery stays open and the same attempt budget applies. |
| `retried:source_changed`, `retried:store_unavailable`, `retried:store_fault` | The binding was rotated or changed between lookup and issuance, or the store was busy or faulted; the next attempt looks the binding up again. |
| `retried:merge_pending` | The pull request's merge ref is absent or still names a merge for an older head; GitHub may simply not have recomputed it yet, so the delivery stays open under the same budget. |
| `failed:resolution_attempts` | Repeated transient faults spent the attempt budget. |

Duplicate and reordered events are compared per stream: the newest dispatched
delivery for the same repository, ref and event class (ref updates and pull
requests are separate streams even when they share a base branch, and merge
groups are a third stream that is compared inside a group only). Arrival
order is not push order — a relay replays its spool, GitHub documents
out-of-order delivery — so the rule is anchored on what was dispatched and on
commit history:

1. an identical transition is a duplicate;
2. a transition starting where the newest one ended continues the stream and
   runs — including a forced rewind and a repeat of an earlier transition;
3. a transition ending where the newest one began is superseded;
4. any other branch push is superseded when its revision is an ancestor of
   the newest dispatched revision. Resolution proves it through Git with only
   commits fetched (`--filter=tree:0`, at most 1024 generations back); a tip
   the remote no longer has, or an ancestor outside the window, proves
   nothing and the push runs.

So pushes `A→B`, `B→C`, `C→D` arriving as `C→D`, `A→B`, `B→C` build `D`
only; neither stale push dispatches, and under `cancel_in_progress` neither
can cancel the tip's run. The in-order case never touches Git for this (rule
2). Tags and pull requests stop at rule 3: a retagged tag is not history, and
one base branch's stream holds unrelated pull requests.

**A merge group is its own stream, and its own ordering.** Duplicate, reordered
and overtaken deliveries inside one group are decided from the group's rows
alone, in one statement per delivery:

1. a delivery whose queue branch and base commit already produced a run is
   `ignored:merge_group_duplicate`, and so is one whose earlier twin (accepted
   before it: earlier receipt, then lower id) is still waiting — exactly one
   delivery of a group stands for it, whichever reaches the lane first;
2. a group that already went away without a run (`merge_group_merged` or
   `merge_group_destroyed` recorded for another delivery of it) settles
   `ignored:merge_group_merged`: a group that arrives after its branch is gone
   never starts a run;
3. `destroyed` cancels the newest run the group produced and settles every
   delivery of the group still waiting as `ignored:merge_group_merged`, then
   settles itself — the cancellation and every settlement in one writer
   transaction, so nothing of the group can start or dispatch behind it;
4. nothing about a group is judged against the base branch's push stream: the
   queue commit is not history of the base branch, and a push that lands
   meanwhile neither supersedes nor duplicates the group.

A refused group publishes a completed check with the **neutral** conclusion, so
GitHub's queue decides instead of waiting ([checks](checks.md#check-identity-for-merge-groups));
`ignored:merge_group_duplicate` publishes nothing, because the group's own run
already has its checks.

Every dispatched run records immutable provenance (`run_provenance`, migration
19): the trigger kind, the delivery and provider, the ref transition, the
pull-request head/base/merge revisions and number, the merge group's queue branch
(`group_ref`, migration 66), the pipeline path and the exact revision the
pipeline was read at, and the compiled pipeline digest. The
worker's expression context is filled from it, so `event.name`, `event.ref`,
`event.key`, `event.base_ref` and `event.pr_number` are real values rather
than unresolved fields (see the [pipeline schema](pipeline-schema.md)).

The controller is the only writer: `intake::dispatch` inserts the run and its
`run_provenance` row in one transaction (`provenance::insert`), so a rolled-back
dispatch leaves neither, and a run without a row reads as a `manual` event. The
worker only reads the facts (`provenance::event_facts`, carried in the worker
protocol) when it builds its expression context; it never records them.

Provenance records what triggered a run, and for a manual run also who: the
Sentinel user or service account that called `POST …/runs` is stored in
`run_provenance.actor_user_id` (migration 64, `provenance::insert_with_actor`).
`GET /runs/{id}` (and the `run` of its wait) returns it as `actor`
(`{user_id, display_name}`), read by `provenance::origin` in the same keyed probe
that reads the trigger, scoped to the run's tenant, with the name resolved only
while the account is a member of that tenant ([API](api.md)). A webhook's sender
is not parsed and not stored as a principal: it is text its author chose, so a
webhook run has `actor` `NULL`, the API omits the field and the web interface
shows nothing, as it does for a manual run recorded before migration 64. The
column is written once with the row.

Settled rows are terminal — the store's trigger refuses reopening one — and
each settlement is logged as `intake_settled` with its delivery and outcome,
and a failed batch as `intake_failed`. A settled delivery on a
forge-associated repository also queues the completed check its outcome owes
([checks](checks.md)); a dispatched run queues the aggregate and one check per
job in the same transaction that creates the run.

Admission is bounded: at most 1024 open deliveries per repository, after which
a new event is `429 rate_limited` (a duplicate is still acknowledged).
Retention is the operator's: `admin intake list --repo rep_… [--state …]`
shows the newest deliveries, and `admin intake purge --older-than 7d` deletes
settled rows that produced nothing, in bounded batches: never an open one, and
never one a run's provenance depends on. The same command retires GitHub
control-event receipts (`github_events`) by age under the same batch bound
(`receipts_purged` in its output), but never one younger than 30 days: a
receipt is what makes a replayed signed control event — a `repository`
rename that revokes a binding, say — a recorded no-op, and GitHub redelivers
for days. GitHub signatures carry no timestamp, so a push whose delivery
record was purged can be replayed; it is then judged by the ordering rule
above, which supersedes a push the branch already moved past.

## Configuration

| File | Purpose |
|---|---|
| `<data_dir>/github-webhook.json` | `{"secret": "…"}` (16–256 printable ASCII), owner-only. Enables the GitHub route. |
| `<data_dir>/source-destinations.json` | the deployment's approved authorities ([sources](sources.md)), read at start; resolution settles `failed:destination_refused` and polling backs off for a binding outside it, before anything is fetched |
| `<data_dir>/master.key` | seals source credentials ([sources](sources.md)); intake tokens are digests and need no key |
| `<data_dir>/intake-work/` | per-delivery scratch repositories for phase two; discarded and recreated on start |
| `<data_dir>/poll-work/` | per-repository scratch for poll credential helpers; discarded and recreated on start |
| `<data_dir>/github-app.json` | the App that authorizes source access **and** publishes Checks ([checks](checks.md)) |
| `<data_dir>/runner-classes.json` | the runner-mode classes this deployment serves (`{"classes": ["sentinel-4vcpu-ubuntu-2404", …]}`); absent, every queued job of a Sentinel class is refused ([configuration](configuration.md#runner-classes)) |

## Verification

- `crates/sentinel-github` unit tests: raw-body HMAC exactness (a reformatted
  body fails), malformed headers, wrong keys, bounded push parsing,
  pull-request parsing (null merge, fork head recorded, malformed pieces
  refused), and merge-group parsing (the queue branch, both stated commits, the
  destroyed reason in either place, malformed and oversized pieces refused).
- `crates/sentinel-pipeline` tests and fixtures: the `on:` mapping form, ref
  pattern matching and its bounds, the digest changing with the policy.
- `crates/sentinel-git` tests: one file at one revision, annotated-tag
  peeling, missing/oversized/unsafe paths, and access that must match the
  remote and its expiry.
- `crates/sentinel-store/tests/intake.rs`: dedup and mismatch, malformed terms
  (including pull-request and merge-group terms), the admission bound,
  digest-only rotatable/revocable secrets, GitHub targets through a bound
  installation only, every validation outcome, retry backoff and attempt
  exhaustion, retention purging settled history only, immutable terms and
  provenance through raw SQL, dispatch creating one run with its images and
  provenance, the duplicate/superseded streams, and a merge group's terms,
  immutability, cascade with its delivery, its open deliveries seeing each other
  as duplicates and the group going away after a destroy.
- `crates/sentinel-intake/tests/dispatch.rs` (Linux, needs `git`, `python3`,
  `openssl`): resolution over a real repository served on loopback HTTPS — a
  push dispatching with exact provenance, duplicate and superseded refusals,
  the policy refusing a branch, annotated-tag peeling, the explicit
  `no_pipeline`/`pipeline_invalid`/`image_unpinned` outcomes, an unreachable
  remote retrying to the attempt budget, a same-repository pull request
  dispatching at the tested merge through a stubbed App token flow, fork and
  unmergeable refusals, a generic binding refusing PR metadata, and a revoked
  binding.
- `crates/sentinel-intake/tests/dispatch.rs` also, for merge groups: a
  `checks_requested` delivery creating one run at the commit GitHub stated (the
  fake asserts the object id it was asked for) with the queue branch in its
  provenance, the `sentinel / ci` and `sentinel / build` names published at that
  commit, a redelivery — before and after a push to the base branch — running
  nothing, a `destroyed` group cancelling its own run and no other, the
  deliveries it overtook closed unsettled, an unreadable head commit refused
  under the attempt budget, a policy without the trigger ignored, and a generic
  binding refused without a fetch.
- `crates/sentinel-intake/tests/dispatch.rs` also: non-adjacent out-of-order
  pushes superseded through Git ancestry with `cancel_in_progress` never
  cancelling the tip, and a forced rewind still running.
- `crates/sentinel-intake/tests/isolation.rs`: a suspended tenant, suspended
  installation or revoked App binding settling its own delivery while another
  tenant's dispatches; a store fault parking one delivery; the destination
  policy refusing before any fetch or listing; a rotation racing issuance
  retried; an idle lane taking no writes; a suspended tenant's poll backing
  off without blocking others; a multibyte failure reason bounded without
  killing the poll lane.
- `crates/sentinel-git/tests/ancestry.rs` (Unix, needs `git`): the ancestry
  window, force-pushed tips, and unauthenticated fetches refusing `ssh`,
  `git://` and plain `http://`.
- `crates/sentinel-intake/tests/runner.rs`: runner mode end to end over a real
  store and resolver — an unbound repository and one bound through another
  installation refused and neither stored, another runner's labels and an
  unhandled activity acknowledged without a row, a `queued` job becoming one
  located job of its class with its later activities updating it, a duplicate
  and a reordered delivery changing nothing, the switch off, a withdrawn
  permission and a removed App refusing the next queued job (the removed App at
  ingest, before a row exists), a class the deployment does not serve and a
  label set naming two classes refused with their audit rows, no Sentinel check
  published, and a canary scan of every answer, row and the database file for
  registration text a payload carried.
- `crates/sentinel-store/tests/runner.rs`: the switch refused naming exactly
  what the installations lack (organization and personal namespaces), accepted
  and audited once it is granted, idempotent, administrator-only, and the flow
  stopping at once on a withdrawn permission or a removed App.
- `crates/sentinel-api/tests/runner_mode.rs`: the two routes over loopback — the
  classes and missing permissions read, a `409` naming exactly what is missing,
  the switch accepted and audited once, `not_configured` without an
  installation, and a credential without tenant administration refused.
- `crates/sentinel-intake/tests/flow.rs`: both ingest paths over a real store,
  including signature/tamper refusals, pull-request terms, merge-group
  acceptance with its terms, dedup and audit, a misplaced merge-group action, an
  unbound repository and another installation's repository both answered and
  neither stored, and lane resolution on a wake and on the idle tick.
- `crates/sentinel-store/tests/poll.rs`: opt-in configuration under tenant
  authority and its bounds, the baseline-then-diff protocol, deterministic
  delivery identities across replays, creation/move/deletion transitions,
  annotated-tag tracking, the overloaded-queue deferral keeping its cursor,
  and rebind/revoke cleanup.
- `crates/sentinel-git/tests/ls_remote.rs` (Linux, needs `git`): real
  `ls-remote` exchanges — heads and tags with annotated peels, oversized
  advertisements, unreachable and option-shaped remotes.
- `crates/sentinel-intake/tests/poll.rs`: the lane end to end — an observed
  move becoming a delivery that dispatches a run, remote failures backing
  the schedule off, and a vanished binding retiring the configuration.
- `crates/sentinel-intake/tests/dispatch.rs` (above) also polls the real
  loopback remote through `GitLister`: baseline, transition, delivery,
  dispatch and provenance with no injected pieces.
- `crates/sentinel-api/tests/api.rs`: the routes over loopback — unscoped
  secrets, size limits, dedup, conflicts, ping, unbound and unsupported
  events, and pull-request actions.
- `crates/sentinel-intake/tests/relay.rs` (Linux, needs `git`, `sh`, `curl`): a
  real push through the example hook — delivery, spooling across a dead
  controller, stable IDs through `--flush`, permanent refusals under `failed/`,
  `429`/`408` kept spooled, spooled pushes delivered oldest first (also ahead
  of a live push), the secret never in curl's arguments, a full spool, and an
  unencodable ref refused without a spool write.
- `crates/sentinel/tests/intake_e2e.rs` (Linux, `server`): the real binaries —
  the server loads its webhook secret and destinations, accepts and
  deduplicates a ref update, validates the binding, resolves the pipeline from
  a repository served on loopback HTTPS, creates a run, logs
  `intake_settled` in order, and the CLI lists the durable record with its run,
  keeps it under retention while purging history that produced nothing.