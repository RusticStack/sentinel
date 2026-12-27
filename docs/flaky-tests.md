# Flaky tests

Sentinel lists tests that failed and then passed on the same commit. It needs no setup beyond a report your job already writes. The list is under **Flaky tests** in the history, at [`GET /tenants/{slug}/repos/{name}/flakes`](api.md) and in the MCP tool `list_flaky_tests`.

## What counts

A test is flaky when it **failed in one attempt of a job and passed in a later attempt of the same job at the same commit**, whether the job was rerun in its run or came again in another.

- Results on different commits prove nothing: the change may be the cause.
- Legs of a matrix are different jobs.
- A test that failed every time is broken, not flaky. Those are counted, not listed.
- A skipped test counts for neither side.

## Which reports are read

| Report | From |
|---|---|
| JUnit XML | An artifact file named `junit.xml`, `*.junit.xml` or `TEST-*.xml` |
| `go test -json` | An artifact file named `go-test.json` or `*.go-test.json`, or the job's own output |

At most four files of 4 MiB each per attempt, and the first 4 MiB of output. A file that cannot be parsed is ignored.

A test is recognised by its suite and name. Parameters are left off, so `adds[case-1]` and `adds[case-2]` are both `adds`, and a Go subtest counts as its top-level test. If one attempt reports a test more than once, a failure wins over a pass, and a pass over a skip.

## How long it is kept

Results are kept as long as the repository's logs (14 days unless changed), and at most 100,000 per repository, the oldest leaving first. Each listed test shows in how many commits it ran, in how many of them it was flaky, how often it failed and passed, and when it last failed.
