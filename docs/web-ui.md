# Web interface

`sentinel-web` (`web/`) is a [Next.js](https://nextjs.org) 16.5 server beside the controller. It renders pages; it stores nothing, holds no secret and decides nothing. The controller, the CLI and MCP work without it.

## One origin, two servers

A reverse proxy serves one public origin and splits it by path ([nginx](../examples/sentinel.nginx.conf), [Caddy](../examples/Caddyfile), [deployment](deployment.md#tls-and-a-reverse-proxy)):

| Path | Answered by |
|---|---|
| `/api/v1/`, `/oauth/`, `/auth/github/`, `/.well-known/`, `/dl/`, `/mcp`, `/device` | the controller |
| everything else | `sentinel-web` |

| Work | Path it takes |
|---|---|
| A page's data | A server component reads the controller with the reader's own session cookie |
| A run with the job it opens at and the first lines of its log | A Go route (`/aggregate/run/{run}`) combines several controller reads into one answer; `/aggregate/run/{run}/summary` does so for the summary |
| Every change, every live update, every log page | The browser calls the controller directly |

No upload, stream or change passes through Next.js, so its limits on bodies and its buffering do not apply to them. The controller authorizes every read and every change; `src/proxy.ts` only sets the script nonce and brings a reader back to the page they wanted after GitHub sign-in.

## Views

| Address | Shows |
|---|---|
| `/` | What needs somebody, first the jobs whose approval waits for the reader, what runs now, and the state of the default branches |
| `/runs` | The newest runs of every repository the reader may read, one press from the page of each; filters for repository, branch, pipeline, state, event, author and what the search field takes: a commit, a branch, the address of a run, or `#482` and `app#482` for the run with that number and the pull request with it |
| `/repositories`, `/repositories/{id}` | Every repository with the state of its default branch, or of the branch that fails while [the default one is not known](intake.md#the-default-branch), those that fail first and those that never ran last. A pipeline that failed on a push counts until it passes or is taken out of the file, also when later commits start only others. A pass of a scheduled run hides no failed push, and the row and the page say when it is "the scheduled run" that fails, or when only runs started by hand speak for the branch; the page links to that run. They are found by name (`?q=`) and organization (`?org=`); of one, its runs with the same filters, or while it has none [what GitHub ran for its commits](checks.md#what-others-say-of-the-commit), and, for people who may start one, a form that starts a run by hand on a branch, with the inputs the pipeline declares there. `/insights` tells how long it takes and what is flaky, `/settings` its source and access, for people who may change them. `/repositories?open={organization}/{name}` leads to the page of one whose id is not known |
| `/runs/{run}` | State, origin and the jobs, open at what somebody comes for: the first failed job, else the one that runs, else the only one, else the summary; canceling and running again, and approving or refusing a job that [asks](pipeline-schema.md#approvals-approval) |
| `/runs/{run}/jobs/{job}` | Why a job failed, and its steps with their log in one document; `?attempt=` names an earlier attempt, `#24` or `#24-31` lines of the log, `#step-{id}` a step |
| `/runs/{run}/summary` | Why the run failed, all jobs on one time axis, artifacts with file previews, caches, the runs beside it, what [other checks of the commit](checks.md#what-others-say-of-the-commit) say on GitHub, what the steps [wrote about themselves](pipeline-schema.md#summaries) |
| `/runs/{run}/log` | The logs of all jobs of a run as one text file, each job by its last attempt and what failed first, without colour codes |
| `/runs/{run}/attempts/{attempt}/log` | The whole log of an attempt as a file, with `?raw` as plain text in the browser |
| `/queue` | The waiting jobs of the reader's organizations by run, each with what its jobs wait for, the workers that come nearest, and whether waiting will end it |
| `/history` | Which repositories got slower; of one, since which run, in which job and phase; `/history/compare` sets two attempts side by side |
| `/history/failures`, `/history/waits` | What fails most often and since which commit; how long jobs waited for a worker |
| `/history/flaky`, `/history/search` | A repository's [flaky tests](flaky-tests.md), and a text search over the logs of its newest runs |
| `/workers`, `/workers/{worker}` | Every worker the reader's organizations may use: state, load, version; for a platform administrator all of them, with isolation, limits, draining and removal |
| `/workers/add` | One command that adds a machine, and its progress until the worker is connected |
| `/organizations`, `/organizations/{name}` | The reader's organizations; for one: overview, repositories with their source and access (`/repositories?show=waiting` lists those that never ran and looks at the pipeline of each), GitHub sync, its [GitHub App](github-app.md), members and what each of them sees (`/members/{user}`), invitations, service accounts, secrets with their import from GitHub Actions, storage with its limits and clean-ups, runners for GitHub Actions, activity |
| `/platform` | For platform administrators: organizations, applications, registration and the domains that join by themselves, worker pools and placement, storage by organization and repository with its limits and clean-ups, backups, Git servers and runner labels, the product key for Windows and the activation of the workers' images, [updates of Sentinel](upgrades.md#updates-from-github) (`/platform/updates`), audit, the last warnings and errors of the controller (`/platform/log`) |
| `/account` | The account's address, password, authenticator app and recovery codes, GitHub link, the browsers it is signed in with, and the apps that act as it |
| `/setup/github` | For platform administrators: the [GitHub App](github-app.md) that organizations without one of their own share. GitHub returns to `/setup/github/created` and `/setup/github/installed`, whoever set out |
| `/login`, `/register`, `/forgot-password` | Password and GitHub sign-in (`/login?organization={code}` through the App of one organization); sign-up as the [registration policy](accounts.md#who-may-come-in) allows; who can set a new password |
| `/verify-email`, `/invitations/accept` | The pages the mailed links open |
| `/setup` | [First-run setup](#first-run-setup) |

Somebody in several organizations chooses at the top of the sidebar whether Overview, Runs, Queue, Workers and History are about one of them or about all. The browser remembers it. Without a choice it is one organization, their personal one first, and the names of the others stand only in the open menu.

A row that has a page opens it wherever it is pressed (`src/components/table/opens.tsx`): one link stretches over it, and its other links and buttons lie above that. J and K move through the rows of a list, and Enter opens one.

A read that failed is shown as a failure with a way to try again, never as an empty list (`Loaded<T>` in `src/api/loaded.ts`; `Load` in `src/components/page/load.tsx` cannot render a value without its failure).

### Accounts and links

- **One-time links** carry their secret behind the `#`. The page takes it out of the address bar and spends it only when the person presses the button. Confirming an address takes the account's password, or a session of that account in this browser.
- **An invitation** waits in the tab's session storage, for at most ten minutes, while the person signs in by password or on GitHub.
- **Step-up** is one dialog for every page: a change goes through `withStepUp` (`src/components/form/step-up.tsx`), which asks for the [proof](accounts.md#confirm-it-is-you) only when the controller refuses for want of one, and then makes the change once more.
- **What cannot be taken back** goes through two dialogs instead (`src/components/form/final.tsx`): what goes, then the name and the whole proof ([when](accounts.md#confirm-it-is-you)). The proof travels [in the request](api.md#the-last-step).
- **Secrets shown once** stay in a dialog that closes only when the person says they are saved.
- **Refusals** are told apart by `details.reason` ([API](api.md#errors)), never by the message.
- **GitHub sign-in** that fails ends on a page of the controller. Its link leads to `/login`, which says what to do and keeps the page that was wanted.
- **The controller's own pages**, `/device` and `/oauth/authorize`, share the session both ways: a sign-in on either side holds on the other, and `/login?next=` may name them.

#### First-run setup

While `GET /setup` says that setup is open, sign-in leads to the wizard: the [setup token](configuration.md#first-run-setup-without-a-shell), the administrator, who gets accounts, the deployment and its first organization, a test message, a review. Everything is created in one request at the end. The answers survive a reload in the tab's session storage; the token and the password are never stored. Afterwards the wizard offers to set up an authenticator app.

### Before the page's script is there

A page comes whole and can be read before its script runs, which takes seconds on a slow device. Links work from the start. Everything else that somebody does until then is kept and done as soon as the page can do it: a button that was pressed, once however often it was pressed; a choice, a text that was typed, a form that was sent; a single key, which waits for the part of the page that it is for. A log that was scrolled meanwhile stays there (`src/components/shell/early.tsx`).

### Live updates

`src/api/live.ts` is the only module that knows how updates arrive. It offers three async generators, the changes in the lists, the versions of a run and the stretches of a log, over the controller's [event streams](api.md#follow-a-run). Asking for the next value is what reads on, so a slow reader slows the source down. The run version and the frame number are the resume tokens: a reconnect repeats and loses nothing.

- **The changes in the lists** (`changes`) come over one connection for all visible tabs of a browser that show the same organization, because without HTTP/2 a browser has six for all of them. A Web Lock says which tab holds it, a `BroadcastChannel` passes on what it hears, and when that tab closes or is hidden the next one goes on from the last event. The streams of a run and of a log belong to their tab.
- **A cut** is mended without a word. When the controller does not answer or asks to wait, the page says so and goes on trying, at most 15 s apart. 40 s without a sign of life count as a cut.
- **A refusal**, before or during a stream, ends it: the page says why and asks for nothing more.
- **A hidden tab** lets go of its connections after 5 s and goes on where it was when it is seen.

### The log

The browser holds one contiguous window of the log, at most 100,000 lines or 16 Mi characters, and draws only the rows on screen. It grows at the end the reader approaches and gives up lines at the other. Lines are numbered by the newlines before them in the whole log, whichever stream wrote them, so a number is right after a jump into the middle too; two streams that write into one line share its number.

### History

The pages count the runs that the controller lists, at most 500 (`src/features/history/measure.ts`); nothing is stored for them.

- **Slower.** A length changed where cutting the row of runs in two leaves the least spread on both sides, with at least eight runs on each and medians that differ by at least a tenth and ten seconds. Only runs and jobs that passed are measured.
- **Failures** are equal when the controller says so (`failure.group`) and the same job failed first.
- **A wait** begins when the jobs before it have ended.

### Changes

A page is rendered on the server; a form or a button on it sends its change straight to the controller (`useChange` in `src/components/form/use-change.ts`) and has the page read again. A refusal stands at the field it is about, or in the form or dialog it came from, and what was typed stays. What cannot be undone is asked first, with what it ends, and twice where something is lost for good.

- **Reason.** A platform administrator who changes people or access of an organization they do not administer gives a reason, once per visit to it (`src/features/organization/reason.tsx`).
- **Secrets.** A secret's value is sent and never read. A command, an invitation link or a token that the controller tells once is only in the page that asked for it: not in the address, a cookie or the browser's storage.
- **Limits.** An empty field inherits. "No limit" is a choice of its own, stored as 0, and a typed 0 is refused ([retention](operate.md#storage)).

#### Worker enrollment

`/workers/add`, or by command line: [workers](workers.md). Only a platform administrator can add a worker, after a fresh step-up.

## Running it

Build on the architecture it runs on, with Node 22.18 or newer, pnpm and Go 1.27 or newer:

```sh
pnpm install --frozen-lockfile
pnpm -C web build          # leaves web/.next/standalone, which needs only Node
node web/.next/standalone/server.mjs
```

[`Containerfile.web`](../examples/Containerfile.web), [`sentinel-web.service`](../examples/sentinel-web.service) and [`sentinel-web.container`](../examples/sentinel-web.container) package that directory.

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_API` | `http://127.0.0.1:7080` | The controller, as reached from this process |
| `SENTINEL_CLIENT_IP_HEADER` | none | The header the reverse proxy names the client in |
| `HOST`, `PORT` | `127.0.0.1`, `3000` | Where it listens |

`GET /healthz` answers while the process serves; the controller's own check is `/api/v1/health`.

### Client addresses

The controller limits sign-in attempts per client address, so both ways to it must name the client. The reverse proxy overwrites `X-Forwarded-For` on the requests it sends to the controller. For the pages, `SENTINEL_CLIENT_IP_HEADER=x-forwarded-for` lets this process pass the last entry of that header on; without it, it names none. `trusted_proxies` in the controller's configuration must list the reverse proxy and this process ([configuration](configuration.md)). Set the variable only while nothing but the proxy can reach the port.

## Security

- **Session.** `__Host-sentinel_session` is `HttpOnly`; this process forwards that one cookie and nothing else from the browser. For a change the browser asks the controller (`GET /me`) for the session's CSRF secret and keeps it only as long as the page, so a session begun on the consent or device page can act here too.
- **Scripts.** Each page has its own nonce; `script-src` has no `unsafe-inline` and no `unsafe-eval`. A style element needs the nonce too; only style attributes are open (`style-src-attr`), because a bar on a time axis stands where its attribute puts it. Such an attribute can move things, but neither run a script nor reach another address. A nonce needs a page rendered per request, and pages are personal anyway, so `cacheComponents` stays off and every page is `private, no-store`.
- **Job output.** Logs are drawn as text nodes. Artifact previews are fetched as downloads, never opened as documents. A log that is opened as plain text is `text/plain` and never guessed to be anything else.
- **Return addresses** are paths on this origin, or `/`.
- **Forms** that can hold a password, a code or a key are sent with `POST` when a browser sends them without the page's script, so nothing of them is in an address. The answer is the same page, empty; nothing is signed in or changed. Forms may go to this origin and to `https://github.com`, where creating the GitHub App ends. The two pages GitHub returns to are answered with a reload when the visit starts on another site, because the session cookie is `SameSite=Strict`.

## Go routes

The routes under `src/app/aggregate` are written in Go, Next.js's experimental `goRoutes`: thin wrappers around `internal/aggregate`. They exist because a page needs several reads, and what the next one is follows from the last: a run says which job failed, its failure which lines of the log to show. If the experiment changes or ends, see [replacing it](../web/internal/aggregate/README.md).

## Stack choice

| Dependency | Reason |
|---|---|
| `next`, `react`, `react-dom` | Server rendering, streaming, routing |
| `tailwindcss`, `@tailwindcss/postcss` (build) | Styles from one token set, `src/app/globals.css` |
| `typescript`, `@types/*` (build) | Strict types, also for the API contract |
| `@playwright/test`, `@axe-core/playwright` (tests) | Browser flows and accessibility rules |
| `@ui-sdk/react`, `@ui-sdk/core` (a beta, pinned to one exact version) | Focus, keyboard and placement of menus, dialogs, lists and the timeline |
| `class-variance-authority` | The variants of a part |
| Inter and Geist Mono (OFL, 32 and 23 KB; extended Latin apart) | Text, and what a machine wrote. `web/scripts/fonts.py` cuts Inter so that it keeps the forms that tell l, 1 and I apart |

The parts in `web/src/components/ui` come from shadcn/ui and are ours since: a button, a field or a table is a native element that needs no script. The icons are Lucide's (ISC), copied into `icons.tsx`; GitHub's mark comes from its Octicons (MIT). There is no state library, fetch wrapper or library that merges class names.

## Verification

| Command | Checks |
|---|---|
| `pnpm -C web typecheck`, `test:unit` | Types; formats, timeline, log window, event streams, colour contrast, path split |
| `go -C web test ./internal/...` | The aggregate against a fake controller |
| `pnpm -C web build && pnpm -C web test:browser` | Flows in Chromium against the fake controller in `web/test/fake` |
| `pnpm -C web budget` | Client script of every page, compressed, against the limits in `web/scripts/budget.mjs` |
| `cargo test -p sentinel-api --test web_browser -- --ignored` | The built interface against a real controller, and every response it reads against the types in `src/api` |
| `node web/test/deployment.ts BINARY` | A whole deployment with real jobs, from its setup on; [before a release](development.md#tests-that-need-more-than-a-toolchain) |

`node web/test/serve.ts` serves the built interface with the fake controller for a look around, `node web/test/dev.ts` does so with `next dev`, `UGLY=1` gives either of them the data that pages break on, and `node web/test/shots.ts <directory>` takes pictures of every page.

## Known limits

- A worker that none of a platform administrator's own organizations may use shows no jobs, labels or drain state: the controller's record of machines does not carry them.
- The display name cannot be changed.
- The sign-up page learns that sign-up is closed only when the form is sent.
