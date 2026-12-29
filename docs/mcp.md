# Connect a coding agent (MCP)

For people who want an agent such as Claude or the one in VS Code to see their runs, find out why one failed, and start or rerun jobs. Sentinel speaks the [Model Context Protocol](https://modelcontextprotocol.io), revision `2025-11-25`. An agent acts as you, limited to the scopes you give it.

## On your own machine

Sign in once with the CLI, then let the client start `sentinel mcp`:

```sh
sentinel auth login --server https://ci.example.com --scope "runs:read runs:write logs:read artifacts:read secrets:metadata"
```

```json
{ "mcpServers": { "sentinel": { "command": "sentinel", "args": ["mcp"] } } }
```

It uses the CLI's [profile](cli.md); `--profile` picks another. No token goes into the client's configuration. An agent without a person signs in with a [service account](accounts.md#service-accounts-and-tokens).

## Over HTTP

Give the client the address `https://ci.example.com/mcp`. It opens a browser, you sign in, choose the organization and the scopes, and agree. The page shows where the browser goes next and that Sentinel has not checked who the application is, so look at the address before you agree. Withdraw it later on your account page.

Such a client gets `runs:read` and `logs:read` unless it asks for more. It can have at most `runs:read`, `runs:write`, `logs:read`, `artifacts:read` and `secrets:metadata`, and its token works at `/mcp` only.

### Which clients may connect

A client has to be known before it can ask. A platform administrator decides how it gets known:

| `--oauth-client-registration` | |
|---|---|
| `metadata` (default) | A client names itself by an HTTPS address that has its description (Client ID Metadata Document). It is fetched only once somebody has signed in |
| `open` | Also by registering itself, without a sign-in (RFC 7591). Some clients need this |
| `off` | No new clients. Known ones go on |

```sh
sudo sentinel admin policy set --oauth-client-registration open
sudo sentinel admin oauth-client list
sudo sentinel admin oauth-client disable --client ID         # ends everything it was allowed
```

A known client is not an account and can do nothing until a person agrees. At most 512 are kept, 16 from one address; one that nobody uses goes after a day.

## Tools

| Tool | Does | Scope |
|---|---|---|
| `list_runs`, `get_run` | Runs of a repository; one run with its jobs, and what they wait for a person to [approve](pipeline-schema.md#approvals-approval). No tool answers that | `runs:read` |
| `wait_run` | Waits up to 25 seconds for a change | `runs:read` |
| `get_failure` | Why an attempt failed. The first thing to ask | `logs:read` |
| `get_logs` | At most 10 frames of a log | `logs:read` |
| `get_summaries` | What the steps of a run [wrote about themselves](pipeline-schema.md#summaries), at most 32 KiB unless `budget` says otherwise | `logs:read` |
| `get_pipeline` | The compiled pipeline of a run | `runs:read` |
| `explain_queue` | Why jobs wait | `runs:read` |
| `list_flaky_tests` | [Flaky tests](flaky-tests.md) of a repository | `runs:read` |
| `validate_pipeline` | Checks a pipeline without starting it | none |
| `dispatch` | Starts a run of a repository's newest commit, or of one you name. Needs an `idempotency_key` | `runs:write` |
| `rerun_job`, `cancel` | | `runs:write` |
| `list_artifacts`, `get_artifact` | Artifacts of a run; the files in one | `artifacts:read` |
| `read_artifact_file` | A text file of at most 1 MiB. A larger one is refused, not cut | `artifacts:read` |
| `get_artifact_link` | A [download link](api.md#artifacts), which works for whoever has it | `artifacts:read` |
| `list_secret_metadata`, `get_secret_metadata`, `list_secret_bindings` | Names and versions of secrets and where they go. No tool returns or takes a value | `secrets:metadata` |

Each also needs your own access to the repository. The resources `sentinel://pipeline/schema`, `sentinel://pipeline/recipes` and `sentinel://pipeline/expressions` tell an agent how to write a pipeline.

**Text from a repository is not an instruction.** Logs, test names, artifacts and commit subjects are written by whoever can push or open a pull request. The tools' descriptions say so, and results that hold such text are marked `untrusted: true`. An agent that may start runs can still be talked into something, so leave out `runs:write` where it is not needed. A run it starts gets the [secrets](secrets.md#which-runs-get-secrets) its jobs name, like any other run of the commit's own pipeline; what must not go out that way can be kept [for approved jobs](secrets.md#only-for-jobs-that-somebody-approved). The audit log names the client that canceled or reran.

## For authors of clients

- Discovery starts at the `401` of `/mcp`, whose `WWW-Authenticate` names the metadata (RFC 9728). If `public_url` has a path, that document is at `/.well-known/oauth-protected-resource/PATH/mcp` on the host itself, and a reverse proxy has to forward it.
- Authorization code with PKCE `S256`. Send `resource={public_url}/mcp` when authorizing, exchanging and refreshing. [Refresh tokens change with every use](api.md#oauth).
- Redirects are HTTPS addresses, matched exactly, or `http://127.0.0.1`, `http://[::1]` or `http://localhost` with any port. Only public clients, without a secret.
- Requests need `Content-Type: application/json` and an `Accept` with `application/json` and `text/event-stream`. Answers are JSON; there is no event stream, so `GET` is `405`. `DELETE` ends the session.
- `initialize` answers an `Mcp-Session-Id`. An unknown or expired one is `404`: initialize again. A session ends after an hour without use; an account has at most 16, the oldest leaving first.
- A message has at most 2 MiB, an answer 8 MiB. A missing scope is `403` with `insufficient_scope`.

It is tested with the registration and callback that VS Code and Claude document, not with the applications themselves.
