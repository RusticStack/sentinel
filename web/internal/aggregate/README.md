# Page aggregates

Each aggregate answers one page with several controller reads, as plain JSON. The contract is `src/api/aggregate.ts`; the callers know only a path and that type.

Next.js marks routes in Go as experimental. If the feature changes or goes away:

1. Next to each `src/app/aggregate/**/route.go`, write a `route.ts` with the same `GET` that builds the same type from `read()` in `src/server/controller.ts` (it already forwards the session, bounds reads and times them out). Keep the bounds: 8 failures, 24 caches, 40 repositories, 50 runs.
2. Delete the `route.go` files, `internal/`, `go.mod`, `goRoutes` in `next.config.ts` and the Go stage of `examples/Containerfile.web`.
3. Run `pnpm test:browser`: the flows cover every part of both aggregates, failures included.

Rules for a new one: `GET` only, no state, no secret, the caller's session on every read, a failure per part instead of a missing part, and a test against the fake controller.
