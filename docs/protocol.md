# Protocol contracts

`crates/sentinel-protocol` holds the shapes every transport shares: the HTTP API used by the CLI, MCP and web UI, and the worker session. It is pure types and functions; no transport code lives here. Everything is bounded and fixed-size where possible so parsing never allocates on the hot path.

## Structured errors

Every error response is one JSON object with `schema: "sentinel.error/1"`, a stable `code`, a human `message`, `retryable`, and optional `request_id` and `details`. Clients switch on `code`; the HTTP status is derived from it and never carries information the code does not. The schema value is a zero-sized marker type: a response with any other schema fails to parse rather than being half-understood.

| Code | Status | Retry unchanged? | Meaning |
|---|---|---|---|
| `invalid_request` | 400 | no | Malformed or semantically invalid |
| `invalid_cursor` | 400 | no | Malformed, expired, or another tenant's cursor (reported identically) |
| `unauthenticated` | 401 | no | Missing or invalid credentials |
| `forbidden` | 403 | no | Authenticated, not permitted |
| `not_found` | 404 | no | Also returned for other tenants' resources |
| `conflict` | 409 | no | Concurrent change or transition not allowed from current state |
| `payload_too_large` | 413 | no | A protocol limit was exceeded; `details.limit_bytes` says which |
| `idempotency_mismatch` | 422 | no | Same key, different body |
| `unsupported_version` | 426 | no | Version or capability set cannot be served |
| `rate_limited` | 429 | yes | Client rate, a full queue, or a busy writer that attempted nothing; back off. `details.retry_after_ms`, when present, is the server's own back-off |
| `internal` | 500 | yes | Server fault; `request_id` locates the log record |
| `outcome_unknown` | 503 | no | The controller stopped waiting for a write that is still queued or running and **may yet commit** (the store's `WriteAmbiguous`). Repeating an unkeyed mutation can apply it twice: re-read first, or repeat with the same `Idempotency-Key` (`details.retry_with_idempotency_key: true`), which replays instead of executing again |
| `upstream_failed` | 502 | no | A third party (GitHub) refused or failed a call the controller made for this request; its body is never echoed. A state or code spent before the call stays spent: start the flow again ([GitHub App](github-app.md#failure-modes-and-recovery)) |
| `storage_full` | 507 | yes | Write refused below the disk watermarks ([storage](storage.md#disk-admission-quotas-and-reclamation)); retry once the controller has headroom |
| `quota_exceeded` | 403 | no | The tenant reached its storage quota; reclaim space or raise it |

`message` and `details` never echo request payloads, secrets or parser fragments.

Codes are additive, so a client meets codes newer than itself. `sentinel_protocol::ErrorCode` parses any code it does not know as `ErrorCode::Unknown` (`#[serde(other)]`; never sent by a server); for such an answer the HTTP status and the document's `retryable` field are authoritative. The CLI switches on the code string and maps unknown codes to exit 1.

## Idempotency

Mutations accept an `Idempotency-Key`: 1 to 64 printable ASCII bytes without spaces, stored inline (65 bytes, no allocation). The server scopes the key to (tenant, principal, route) and records the 128-bit FNV-1a fingerprint of the request body with the first response, in the transaction of the mutation itself. Decision table, evaluated there:

| Stored record | Decision |
|---|---|
| none, or older than 24 hours | execute and store |
| same fingerprint | replay stored response, do not execute |
| different fingerprint | `idempotency_mismatch` |

The fingerprint is not cryptographic: only the caller can collide it, against their own earlier request, and the scope is per authenticated principal.

## Event sequences and cursors

Each event stream (run events, an attempt's log frames, a tenant's audit feed) is numbered by a dense per-stream `Seq` assigned by the writer in commit order, so resuming is one indexed range scan. A `Cursor` is an opaque fixed-size token: 42 bytes (version, tenant, stream kind, stream ID, sequence) encoded as `c1` plus 84 lowercase hex characters. Parsing takes the caller's tenant and rejects a cursor issued for another tenant; that rejection is reported to the client as `invalid_cursor`, indistinguishable from a malformed one. Pages report `next` (absent when exhausted) separately from `complete`, which tells log readers whether upstream truncation or gaps occurred.

**On the wire.** The attempt-log route (`GET /attempts/{id}/logs`) and the failure-context route accept `cursor` and the log route answers its `next` as a `c1` cursor, bound to the tenant and attempt ([API](api.md#routes)); the plain frame sequence (`after=<seq>`) is an alternative position. The run list pages by the last run's ID (`before=run_…`, answered as `next`), which is route-level query syntax, not the versioned `c1` contract.

## Size limits

Enforced from declared lengths before any body is read; exceeding one is `payload_too_large`.

| Limit | Value |
|---|---|
| API JSON body | 1 MiB |
| GitHub webhook body | 4 MiB (`intake::MAX_WEBHOOK_BODY_BYTES`, which the route enforces; GitHub's own cap is 25 MiB) |
| `.sentinel.yml` file | 256 KiB |
| Worker control message | 64 KiB |
| Runner-mode JIT configuration (`RunnerConfig`) | 65,536 bytes (`MAX_RUNNER_CONFIG_BYTES`) |
| Log frame payload | 32 KiB; larger output is split, never dropped |
| Unacknowledged log frames per worker | 256 |
| List page | default 100, maximum 500 |
| Idempotency key | 64 bytes |
| Agent diagnostic text | default 8 KiB, ceiling 64 KiB |
| Names and labels | 128 bytes |
| Items in any list field | 64 |
| Artifact data frame payload (`ArtifactData`) | 48 KiB |
| Files in one artifact offer message (`ArtifactOffer`) | 32 (`MAX_ARTIFACT_OFFER_ENTRIES`; a larger artifact offers in batches) |
| Files in one artifact | 4,096 |
| One artifact's bytes | 4 GiB |
| All artifact bytes of one run | 16 GiB |
| Artifact name | 64 bytes |
| Artifact file path | 1,024 bytes |
| OAuth form body (token, revocation, device authorization, consent) | 8 KiB |
| Worker labels per profile | 16 |
| One cache chunk payload | 48 KiB (must fit a control frame whole) |
| One handoff artifact | 1 GiB (`handoff::MAX_BYTES`) and 4,096 entries |
| One handoff body frame (`Handoff`) | 48 KiB |
| Outputs one job context carries | 8 per producing job, 1,088 bytes per name and value |

Invariants between limits are compile-time assertions. Raise a limit only with a measured need and a note here.

## Worker negotiation

A session opens with `Hello { protocol_min, protocol_max, capabilities, arch, software }`, the worker's identifier and its capacity. Only a machine whose certificate the controller knows gets that far: an unknown one ends the TLS handshake with the alert `unknown_ca` and a revoked one with `certificate_revoked` (`sentinel_link::tls`). The controller answers with the highest protocol version both sides share, 1 today, and the capability bits it recognises. Unknown bits are masked, never rejected.

| Bit | Capability |
|---|---|
| 0 | `OCI_ROOTLESS`: rootless Podman with user namespaces |
| 1–3 | `CGROUP_CPU`, `CGROUP_MEMORY`, `CGROUP_PIDS` |
| 4 | `REFLINK` on the cache volume |
| 5, 6 | `KVM` usable by the worker's account, `KVM_NESTED` when the host is itself a guest |
| 7–9 | `ISOLATION_CONTAINER`, `ISOLATION_MICROVM`, `ISOLATION_NATIVE` |
| 10, 11 | `OS_LINUX`, `OS_WINDOWS` |

Bits 0 to 3 are required. Bits 7 to 11 decide which jobs a worker is offered. Rejections are typed: `unsupported_version` names the supported range and whether the worker is the side to upgrade, `missing_capabilities` names the missing bits, `invalid_range` flags `protocol_min > protocol_max`. A worker asks again after about three minutes, since only an upgrade of one side helps. `software` is a diagnostic string and never a compatibility input. How the version changes after the first release is in [changing a format](compatibility.md).

## Worker messages

The messages are `ClientMessage` and `ServerMessage` in `sentinel_link::session`, whose module comment describes the two connections, beats and frames. The rules that are not visible in the types:

- **Revocation.** The controller asks once more, after a session is registered, whether its worker was revoked in the meantime, so a revocation between the welcome and the registration ends the session too.
- **Cancellation.** `Cancel` is pushed when a cancel commits, at most 1,024 attempts per message, and the next `Pong` repeats it. An attempt the worker no longer holds is ignored.
- **Before a job starts** the worker acknowledges the offer and asks for its spec. It then receives, in this order: the job's `Context`, the declared outputs of the jobs it needs (`ContextOutputs`, over as many frames as they take), the access to its source, one `CheckoutSource` per additional checkout counting from 1, its secrets, and the spec. The worker refuses frames out of order.
- **Secrets** travel only after the durable acknowledgement, tied to the attempt and its fence. A bundle is at most 1 MiB, a value at most 64 KiB, a chunk at most 48 KiB. The worker checks the targets against the spec before it touches a file or a container. Owned secret buffers are wiped when dropped; copies inside libraries (rustls' record buffers, the JSON parse of registry credentials) are not, so wiping is best effort. Controller and worker therefore run without core dumps, and so do job containers.
- **Artifacts** are offered by content before a body travels: `ArtifactOffer` states each file's path, BLAKE3 digest, length and mode, and `ArtifactHeld` names the ones the tenant already holds. The rest follow in the order of the offer, and each body is checked against its digest. A file that was not offered, or an end before the offer is closed, fails the artifact ([storage](storage.md#digest-first-publication)).
- **Handoffs** stream an artifact of a needed job to the worker. The controller sends 64 frames and then one more for each the worker grants with `HandoffCredit`; zero frames end the stream.
- **Runner leases** ([runner mode](runner-mode.md#a-runners-life)): nothing is registered at GitHub before the worker accepted the offer. An offer nobody answers within five seconds is taken back, and a worker that declined is left alone for 30 seconds. Only `RunnerEnded`, a `RunnerHeld` that no longer names the lease, or the worker's revocation frees its capacity, so `RunnerHeld` also repairs what a lost link swallowed.
- **Remote cache** transfers ([cache](cache.md)) resume at an offset the receiver names with the digest of what it holds. The digest of an upload travels at its end, because the worker hashes while it sends.
