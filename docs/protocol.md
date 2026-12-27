# API conventions

What all routes of the [HTTP API](api.md) have in common. The messages between controller and worker are not an interface for others; they are described in the crates `sentinel-protocol` and `sentinel-link`.

## Structured errors

Every error is one JSON object: `{"schema": "sentinel.error/1", "code", "message", "retryable", "request_id"?, "details"?}`. Decide by `code`. New codes can appear; for one you do not know, go by the HTTP status and `retryable`. Messages never repeat what you sent.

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
| `outcome_unknown` | 503 | no | The controller stopped waiting for a write that is still queued or running and **may yet commit**. Repeating an unkeyed mutation can apply it twice: re-read first, or repeat with the same `Idempotency-Key` (`details.retry_with_idempotency_key: true`), which replays instead of executing again |
| `upstream_failed` | 502 | no | A third party (GitHub) refused or failed a call the controller made for this request; its body is never echoed. A state or code spent before the call stays spent: start the flow again ([GitHub App](github-app.md#failure-modes-and-recovery)) |
| `storage_full` | 507 | yes | Write refused below the disk watermarks; retry once the controller has headroom |
| `quota_exceeded` | 403 | no | The tenant reached its storage quota; reclaim space or raise it |

## Idempotency

A route that creates something accepts an `Idempotency-Key` header of 1 to 64 printable ASCII characters without spaces. It holds for 24 hours, for you and for that route:

| You send the key again with | You get |
|---|---|
| the same body | the first answer, and nothing happens twice |
| the same body, while the first request still runs | `outcome_unknown`; ask again with the same key |
| another body | `idempotency_mismatch` |

## Cursors

A cursor (`c1...`) is a position in one log for one organization. Pass it back unchanged. One that is damaged, or belongs to something else, is `invalid_cursor`.

## Size limits

A request over a limit is refused with `payload_too_large` before it is read.

| | Limit |
|---|---|
| JSON body | 1 MiB |
| OAuth form | 8 KiB |
| GitHub webhook | 4 MiB |
| Pipeline file | 256 KiB |
| Items on a page | 100 by default, at most 500 |
| Failure view and diagnostics | 8 KiB by default, at most 64 KiB |
| One artifact | 4 GiB and 4,096 files; its name 64 bytes, a path in it 1,024 |
| All artifacts of a run | 16 GiB |
