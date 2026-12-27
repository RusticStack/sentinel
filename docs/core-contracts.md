# Core contracts

`crates/sentinel-core` defines the identifiers and the job/run state machine every Sentinel process shares. It is pure logic with one dependency (`uuid`), no allocation on any path, and one-byte enum representations, so the controller can evaluate a transition inside a SQLite transaction at the cost of a few comparisons.

## Identifiers

| Type | Prefix | Meaning |
|---|---|---|
| `UserId` | `usr_` | Human or tenant-bound service principal; never a credential |
| `TenantId` | `tnt_` | Organization or personal namespace; root of every ownership check |
| `RepoId` | `rep_` | Repository binding inside a tenant, distinct from GitHub's numeric ID |
| `RunId` | `run_` | One compiled pipeline execution for one source revision |
| `JobId` | `job_` | One job of a run, immutable after compilation |
| `AttemptId` | `att_` | One execution attempt; reruns create new attempts |
| `WorkerId` | `wrk_` | Identity a worker generates at enrollment |
| `TokenId` | `tok_` | Handle for one issued API credential; names the record, never the secret |
| `PoolId` | `pol_` | A worker pool, dedicated to a tenant or shared under explicit grants |
| `SessionId` | `ses_` | Handle for one browser session; the cookie secret is separate |
| `InvitationId` | `inv_` | Handle for one invitation; the redeemable secret is separate |
| `InstallationId` | `ins_` | One forge App installation; inactive until bound to a tenant |
| `StepIndex` | | `u16` position of a step inside its job |
| `Fence` | | `u64` per-job generation; `0` means never leased |

IDs are random UUID v4 stored inline as 16 bytes. Text form is `<prefix>_<canonical lowercase uuid>`, fixed length, and parsing rejects wrong prefixes, uppercase, non-v4 bytes and trailing characters. An ID grants nothing: every query joins through the tenant that owns the row.

`sentinel-core::auth` holds allocation-free roles, permission bit sets, credential scope bounds and borrowed namespace validation. Live database authorization is documented in [Authorization](authorization.md); the state-machine `Actor` below is a separate controller/worker transition contract.

Each lease strictly increments the job's fence. A worker presents its fence with every event; a fence that is not the current one is rejected before the transition table is consulted, so a paused-then-resumed worker, a duplicate acknowledgement or a replayed completion can never touch a newer attempt.

## Job states and events

States: `blocked -> queued -> leased -> preparing -> running -> finalizing -> terminal(outcome)`.

Outcomes, in aggregation precedence from lowest to highest: `passed`, `skipped`, `canceled`, `timed_out`, `failed`, `infra_failed`. `passed` and `skipped` count as success.

| Event | Allowed actor | From | To |
|---|---|---|---|
| `DependenciesSatisfied` | controller | blocked | queued |
| `Skip` | controller | blocked, queued | skipped |
| `ConditionFailed` | controller | blocked | infra_failed (class `preparation`) |
| `CancelBeforeStart` | controller | blocked, queued | canceled |
| `QueueTimedOut` | controller | blocked, queued | timed_out |
| `LockTimedOut` | controller | blocked, queued | timed_out (class `resource_lock`) |
| `Leased(fence)` | controller | queued | leased (fence must increase) |
| `OfferLapsed` | controller | leased | queued (fence unchanged; the attempt was declined or never acknowledged) |
| `PreparationStarted` | worker | leased | preparing |
| `StepsStarted` | worker | leased, preparing | running |
| `FinalizationStarted` | worker | preparing, running | finalizing |
| `Passed` | worker | finalizing | passed |
| `Failed(class)` | worker | leased … finalizing | outcome of the class |
| `LeaseExpired` | controller, reconciler | leased … finalizing | infra_failed |
| `WorkerLost` | controller, reconciler | leased … finalizing | infra_failed |
| `Reconciled` | reconciler | leased … finalizing | infra_failed |
| `Requeued(class)` | worker, controller, reconciler | leased … finalizing | queued (fence unchanged); in place of the event that would end the job `infra_failed`, when it [runs again by itself](pipeline-schema.md#running-again-after-a-fault-repeatable) |
| `Rerun` | controller | any terminal, cancel not requested | queued (fence unchanged) |

`ConditionFailed` ends a blocked job whose `if` could not be evaluated when its dependencies finished; the compiler types every condition, so it is reachable only from a run spec stored before conditions were typed or from a corrupt one, and it exists so that case is a visible failure instead of a silent skip or a silent run.

A rerun is more than the `Rerun` edge on the one job. The store operation that applies it also clears the run's `cancel_requested` flag and returns every `skipped` job downstream of the rerun job (following skipped jobs only, and leaving any job with cancellation desired alone) to `blocked`, so the schedule decision is made again against the new attempt; jobs that ran keep their results. That revival is a controller-only store write guarded by state and cancel flag, not a `JobControl` edge, like the GitHub check-run rerequest. See [pipeline schema](pipeline-schema.md#run-specification).

Anything else is rejected without changing state: `Forbidden` (wrong actor), `StaleFence`, `Invalid` (no such edge), or `AlreadyTerminal` (terminal states absorb every event except a controller `Rerun`, which lets callers treat duplicate completions as idempotent acknowledgements). `OfferLapsed` returns an unacknowledged lease to the queue without rewinding the fence, so the lapsed attempt's worker is stale in every direction and the next lease strictly advances. `Rerun` is the only exit from terminal: it re-queues the job under the same compiled spec without touching the fence, so the next lease advances it and a late report from the previous attempt is stale. A cancelled job cannot be rerun. The tests enumerate every state, event and actor combination and assert the machine never panics and never mutates on error.

## Failure classes

Each class maps to exactly one outcome, so storage can never hold a contradictory pair:

| Outcome | Classes |
|---|---|
| failed | `command_failed`, `command_signaled`, `out_of_memory` |
| timed_out | `execution_timeout`, `queue_timeout`, `resource_lock` |
| canceled | `canceled` |
| infra_failed | `preparation`, `lease_expired`, `worker_lost`, `reconciled`, `publication`, `runtime` |

`runtime` is the container runtime failing to run a step — the exec never started or the runtime errored — as opposed to the command failing. `resource_lock` is a job that waited out the bound it declared for an external resource another job still held, and the job row names the resource in `lock_wait` ([storage](storage.md#external-resources)). `infra_failed` is never attributed to the repository and is what the CLI, GitHub check and MCP diagnostics distinguish from a real test failure.

## Cancellation

Cancellation is durable desired state on the job (`cancel_requested`), set once and never cleared by a cancel path; the single exception is a GitHub check-run rerequest, which deliberately starts a cancelled job over and resets the flag with it ([checks](checks.md#rerequests-and-lifecycle-reconciliation)). If the job is `blocked` or `queued`, the controller finishes it immediately with `CancelBeforeStart` and decides its dependents. If it is leased but never started, it ends `canceled` (`OfferLapsed` then `CancelBeforeStart`, both controller edges) the moment the offer goes back. If a worker owns it, the flag is delivered on the session; the worker terminates the process group gracefully, then forcibly after the grace period, and reports `Failed(Canceled)` with its fence. If the worker never reports, lease expiry produces `infra_failed` and the flag still prevents any rerun from starting. Superseded runs, tenant suspension and operator cancel all use this one path.

The run row also carries `cancel_requested`, set when the whole run is cancelled (`cancel_run`, which supersession uses, and tenant suspension) and not by cancelling a single job. It is what `cancelled()` answers in a job condition, what the API and web interface show as "cancel requested", and one of the conditions under which an attempt may fetch its source. A rerun of one of its jobs, or a GitHub check-run rerequest, clears it: both resume the run.

## Run aggregation and dependencies

Run state is derived, never stored as truth: recomputed from the job rows in the transaction that changed a job. It is `pending` until any job is worker-owned or finished, `active` while any job is unfinished, and terminal once every job is terminal, taking the highest-precedence outcome; a run whose jobs were all skipped is `skipped`. The precedence is the derived `Ord` order of `Outcome`, so reordering its variants silently changes the outcome of every aggregated run, and `skipped` counts as success unless every job was skipped.

Dependency policies: `on_success` (default) starts when the upstream passed or was skipped, `always` starts on any outcome except canceled, `on_failure` starts on failed, timed out or infra-failed. A non-terminal upstream means keep waiting; a false decision skips the dependent. The controller applies them at the schedule phase (`release_dependents`): a job with no `if` is `on_success`, and a job's `if` is evaluated there, with `always()` and `failure()` expressing the other two policies and an `if` that calls no status function also requiring `success()` ([job conditions](pipeline-schema.md#expressions)). A skipped upstream satisfies `on_success` only when it was skipped by its own condition; one skipped because something upstream failed counts as a failure for its dependents, so a failure is never bypassed through a skipped job. Because a rerun returns such skips to `blocked` (above), a run whose failed job was rerun and passed is `active` until its revived dependents finish and is never `passed` while a required job has not run.

## Timestamps

`UnixMillis` is UTC wall-clock provenance in signed 64-bit milliseconds. `AttemptTimestamps` records when the controller committed entry into each state, first entry wins, so reordered or duplicated messages cannot move a time later. No duration is ever computed from two of these; monotonic nanosecond fields carry latencies, as the runtime foundations contract requires.

**Deadline clock.** Decisions that depend on the passing of time (a lease running out, an offer not acknowledged in time, a queue or execution timeout, an idempotency key's TTL) never read the wall clock. They read `UnixMillis::steady()`: the wall clock once, at the controller process's first read, plus the monotonic time elapsed since. A forward NTP step or a VM resume therefore moves it by the time that really passed, so it can neither expire every acknowledged lease at once nor extend one. The columns those decisions compare against hold values of this clock, not of the wall clock: `attempts.offered_ms`, `acked_ms`, `lease_until_ms` and `released_ms`, `jobs.queued_ms` and the per-state stamps a transition writes, and `idempotency_keys.created_ms`. Everything else (sessions, tokens, audit rows, policy `updated_ms`, check publications, `workers.last_seen_ms`) is wall-clock provenance. Because the clock is anchored once, a stored deadline-clock value differs from the wall clock by the sum of the wall-clock steps the process has absorbed since it started: on an ordinary host that is zero, and after a step it is the size of the step. A restart anchors again, from the wall clock: durable values are comparable across it only as wall-clock values are, so an outage is measured by the wall clock (a step during the outage counts as part of it), and startup reconciliation expires the leases that wall-clock time says ran out while the controller was down. Commands that stamp rows from another process (host-local `admin cancel`) use the wall clock, and are off by at most the step the controller has absorbed.

## Persistence

Tables persist `state` and the outcome as one-byte codes, `fence` as an integer, `cancel_requested` as a flag, and the timestamp columns above. Every transition is `UPDATE … WHERE id=? AND state=? AND fence=?` with the new values from `JobControl::apply`, which is the compare-and-set that makes the fence meaningful. The store decodes those codes before `apply` sees them: a `fence` below zero, a flag that is neither 0 nor 1, or a code outside the two tables above is `corrupt`, the row-specific refusal, never a state the machine is asked about. A wrapped fence would read as `u64::MAX`, which no lease can advance, so damage has to be named at the boundary.
