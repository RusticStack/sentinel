# Test reports and failure messages

For authors of pipelines. When a step fails, Sentinel shows the errors and failed tests it finds instead of the last lines of the log. The web interface, `GET /api/v1/attempts/{id}/failure` and the MCP server all show the same ones.

What it finds never decides anything. A job fails because a command failed, and a report full of errors does not fail a command that passed.

## Without doing anything

The output of a failed step is searched for what these tools print:

| | |
|---|---|
| Rust | `cargo`, `rustc`, panics, `cargo nextest`, and `--message-format=json` |
| Go | `go test`, `go build`, `go vet`, testify, and `go test -json` |
| Python | pytest |
| JavaScript and TypeScript | vitest, jest, tsc, ESLint |
| Others | compilers that write `path:line:column: error:`, such as GCC, Clang, javac and mypy, and the linker they call |

- Only the first errors of a very long log and those near the end of the failed step are found at once; the API returns a `next_cursor` to go on.
- Without `-v`, `go test` does not say which of two `--- FAIL` lines is its own if a passing test prints one. `go test -json` does.
- Nothing is searched in a step that passed.

## Report files

A tool that writes JUnit XML gives more precise results. Publish the file as an artifact, also when the job fails:

```yaml
artifacts:
  - name: reports
    paths: [junit.xml]
    when: always
```

Files are recognized by name:

| Name | Format |
|---|---|
| `junit.xml`, `*.junit.xml`, `TEST-*.xml` | JUnit XML |
| `sentinel-diagnostics.json`, `*.sentinel-diagnostics.json` | the format below |

At most 4 report files in 8 artifacts are read, and at most 4 MiB of a JUnit file. The [list of flaky tests](flaky-tests.md) reads the same JUnit files, and `go-test.json`.

Artifacts are not searched for secrets, so only somebody who may read a run's artifacts sees what report files say.

## Your own format

A script can translate any tool's output:

```json
{
  "schema_version": 1,
  "producer": { "name": "my-adapter", "version": "2" },
  "diagnostics": [
    {
      "severity": "failure",
      "message": "TestCreateUser: expected status 201, got 500",
      "code": "integration_failure",
      "failure_class": "command_failed",
      "source": { "path": "internal/users/create_test.go", "line": 87, "column": 1, "end_line": null, "end_column": null },
      "test": { "name": "TestCreateUser", "package": "example/internal/users", "class_name": null },
      "step": { "index": 2, "key": "integration" },
      "evidence": []
    }
  ]
}
```

Paths are relative to the repository, lines and columns count from 1, and a step's `index` counts from 0. A field that is not in the format makes the whole file invalid. A file holds at most 1,024 diagnostics and 1 MiB, a message 16 KiB.

## How sure it is

Each report says where it comes from: `fresh` was read from this attempt's own complete output, `advisory` comes from a file the job wrote, and `incomplete` means that something was cut, damaged or missing. An answer has at most 20 diagnostics and 8 KiB unless you ask for more, and it counts what it left out.
