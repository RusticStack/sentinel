# Threads, logs and identifiers of the services

For whoever changes the controller's or the worker's process: how it starts and ends, what it writes to its log, and what its identifiers mean.

## Starting and ending

A service has two phases. The first reads every file, key, address and setting it needs and changes nothing; `--check` is this phase alone. The second opens the store, binds the addresses and starts the parts, in that order, so a service that says it is ready is.

Every thread a service cannot live without is started with `sentinel_core::vital::spawn`. When one of them ends, by a panic or by returning, the main thread learns of it at once, logs `thread_ended` with its name, and ends the process with status 1 after stopping the rest. A thread that serves one connection or one job is not vital, and its panic is its own.

Each phase of a stop has a time limit. The controller stops its parts in 15 seconds, closes worker sessions in 2 and drains the store in 10; a worker has 45 seconds to hand its jobs back. What has not ended by then is named in `parts_left_running`, and the process ends without it: rows that a next start has to settle are settled there. A running backup is interrupted. The main thread waits for a signal, a dead thread or a stop, without polling.

## Logs

Logs go to standard error, as text or, with `log_format = "json"`, one object per line with `timestamp`, `level`, `target` and `fields`. `fields.event` is a stable name such as `service_initialized`, `thread_ended` or `service_stopped`. `--help`, `--version` and `--check` answer on standard output. A mistake in the command line or the configuration is reported in plain text, before logging starts.

Log identifiers, counts, sizes and durations. Never log a credential, a configuration value, an environment, the output of a command, or a document somebody sent.

### Bounded output and loss semantics

| Boundary | Policy |
|---|---|
| Diagnostic queue | 256 complete records, nonblocking admission |
| Record admission limit | 16 KiB of formatted bytes, including the newline |
| Queued record allocations | At most 4 MiB, plus the active sink record and per-producer record buffers |
| Queue full | Drop the new record; increment `full` |
| Oversized event | Drop the whole record; increment `oversized`; never intentionally emit a truncated JSON object |
| Closed sink queue | Drop/count `closed` |
| Sink write/flush error | Count `io_errors`; do not recursively log into the failed sink |
| Shutdown flush | Wait at most 500 ms; incomplete drain or sink errors cause service exit code 1 |

A best-effort `diagnostic_loss` event reports losses seen before the final drain; it can itself be dropped or filtered and is not proof of complete output. There is no durable diagnostic retention or remote metric endpoint. A partial OS write can also leave incomplete output after a sink failure.

The byte limit bounds queued output, **not all formatting or span allocations** inside the subscriber. Call sites must keep metadata and concurrent producers bounded; raw job logs must not flow through this formatter. These internal events are intentionally lossy under pressure; job logs use the separate durable, acknowledged spool ([logs](logs.md)).

## Identifiers

Runs, jobs, attempts, requests and the rest have types of their own over random UUIDs, written as `run_<uuid>`, `job_<uuid>`, `att_<uuid>`, `req_<uuid>`. Parsing refuses another type's prefix and any spelling but the canonical one. A run and a job keep their identifier; every execution gets a new attempt. An identifier proves nothing about who may use it, and is neither an idempotency key nor a lease's fence.

## Durations

A duration comes from the monotonic clock of the process that saw both ends, in integer nanoseconds or milliseconds, and says so in its name (`_ns`, `_ms`). What was not measured is absent, not zero. Durations taken on different machines are never subtracted from each other, and times of jobs that overlap are never added up. The benchmark harnesses write their records under the same rules ([performance](performance.md)).
