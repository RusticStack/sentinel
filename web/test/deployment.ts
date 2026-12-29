/**
 * The interface of a whole deployment, with real jobs: a controller with a data directory of its own, one worker with
 * rootless Podman and a Git server over SSH, all on this machine and all gone afterwards.
 *
 *     node test/deployment.ts <path of the sentinel binary>      # KEEP=1 leaves it running at the end
 *
 * It needs the step agent of docs/development.md in SENTINEL_AGENT or beside the binary, the built interface, Playwright's Chromium, rootless Podman, git, ssh-keygen, curl and /usr/sbin/sshd, and
 * the registry of BUSYBOX. It is no part of the suite: docs/development.md says when it is run.
 */
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { chmodSync, copyFileSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import path from "node:path";
import { chromium, expect, type Page } from "@playwright/test";
import { type Answer, events, json, judge } from "./contract.ts";
import { freePort, serving } from "./serving.ts";

const binary = path.resolve(process.argv[2] ?? "");
if (!process.argv[2] || !existsSync(binary)) throw new Error("usage: node test/deployment.ts <path of the sentinel binary>");
// Without it the worker connects, and no job ever starts.
if (!existsSync(process.env.SENTINEL_AGENT ?? path.join(path.dirname(binary), "sentinel-agent"))) throw new Error("no sentinel-agent: docs/development.md says how to build it");
const BUSYBOX = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
const PASSWORD = "correct horse battery staple";
const ROOT = "root@example.invalid";

const dir = mkdtempSync(path.join(tmpdir(), "sentinel-web-"));
const at = (...parts: string[]) => path.join(dir, ...parts);
const [apiPort, linkPort, sshPort, webPort] = [await freePort(), await freePort(), await freePort(), await freePort()];
const origin = `http://127.0.0.1:${webPort}`;
const api = `http://127.0.0.1:${apiPort}`;
const children: { name: string; process: ChildProcess }[] = [];
let over = false;

/** Runs until the end, and its log goes to a file that a failure shows the end of. */
function start(name: string, command: string, args: string[]) {
  const child = spawn(command, args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  const log = createWriteStream(at(`${name}.log`));
  child.stdout.pipe(log);
  child.stderr.pipe(log);
  child.on("exit", (code) => over || console.error(`${name} ended early with ${code}`));
  children.push({ name, process: child });
}

/** Ends once the process has written `text` to its log. */
async function says(name: string, text: string) {
  await expect.poll(() => (existsSync(at(`${name}.log`)) ? readFileSync(at(`${name}.log`), "utf8") : ""), { timeout: 60_000, message: `${name} never said ${text}` }).toContain(text);
}

const run = (command: string, args: string[], input?: string, env: Record<string, string> = {}) =>
  execFileSync(command, args, { cwd: dir, encoding: "utf8", input, env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "inherit"], timeout: 120_000 }).trim();
const admin = (...args: string[]) => run(binary, ["admin", ...args, "--data-dir", at("controller")]);

const AUTHOR = { GIT_AUTHOR_NAME: "Rui Tanaka", GIT_AUTHOR_EMAIL: "rui@example.invalid", GIT_COMMITTER_NAME: "Rui Tanaka", GIT_COMMITTER_EMAIL: "rui@example.invalid", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
const git = (...args: string[]) => run("git", ["-C", at("work"), ...args], undefined, AUTHOR);

/** Commits `files` to a branch made from main and pushes it. */
function push(branch: string, subject: string, files: Record<string, string>) {
  git("checkout", "-q", "-B", branch, ...(branch === "main" ? [] : ["main"]));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(at("work", name)), { recursive: true });
    writeFileSync(at("work", name), text);
  }
  git("add", "-A");
  git("commit", "-q", "-m", subject);
  git("push", "-q", at("origin.git"), branch);
}

const pipeline = (jobs: string) => `schema: 1
on: [push]
jobs:
${jobs.replaceAll("IMAGE", BUSYBOX)}`;
const SMALL = "    resources: {cpu: \"0.5\", memory: 256MiB, disk: 1GiB}\n";
const PASSES = pipeline(`  build:
    image: IMAGE
${SMALL}    steps:
      - id: compile
        run: echo compiling && sleep 6 && mkdir -p out && echo built > out/app
    artifacts:
      - {name: app, paths: ["out/**"]}
`);
const FAILS = pipeline(`  build:
    image: IMAGE
${SMALL}    steps:
      - {id: compile, run: echo compiling}
  test:
    needs: [build]
    image: IMAGE
${SMALL}    steps:
      - id: unit
        run: cat test-output.txt; exit 101
`);
const ENDLESS = pipeline(`  soak:
    image: IMAGE
${SMALL}    steps:
      - id: loop
        run: i=0; while true; do i=$((i+1)); echo "round $i"; sleep 1; done
`);
const ASKS = pipeline(`  ship:
    image: IMAGE
    approval: {ask: "Ship the ledger?"}
${SMALL}    steps:
      - {id: ship, run: echo shipped}
`);
const NOWHERE = pipeline(`  render:
    image: IMAGE
    runs_on: {labels: [gpu]}
${SMALL}    steps:
      - {id: render, run: "true"}
`);
const BY_HAND = `schema: 1
on: [manual]
inputs:
  target: {type: choice, values: [staging, production], description: Where it goes}
jobs:
  ship:
    image: IMAGE
    env: {TARGET: "\${{ inputs.target }}"}
${SMALL}    steps:
      - {id: ship, run: 'echo "shipping to $TARGET"'}
`.replace("IMAGE", BUSYBOX);
/** What `cargo test` prints. */
const TEST_OUTPUT = `
running 2 tests
test total::tests::adds ... ok
test total::tests::rounds_up ... FAILED

failures:

---- total::tests::rounds_up stdout ----

thread 'total::tests::rounds_up' (17) panicked at src/total.rs:9:9:
assertion \`left == right\` failed: a half cent is the customer's
  left: 1999
 right: 2000
note: run with \`RUST_BACKTRACE=1\` environment variable to display a backtrace


failures:
    total::tests::rounds_up

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: test failed, to rerun pass \`--lib\`
`;
const SOURCE = "pub fn total(cents: f64) -> i64 {\n    cents as i64\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn rounds_up() {\n        assert_eq!(super::total(1999.5), 2000, \"a half cent is the customer's\");\n    }\n}\n";

const browser = await chromium.launch();
const context = await browser.newContext({ baseURL: origin, viewport: { width: 1440, height: 900 } });
const errors: string[] = [];
context.on("weberror", (error) => errors.push(error.error().message));
context.on("console", (message) => message.type() === "error" && !message.text().startsWith("Failed to load resource") && errors.push(message.text()));
const page = await context.newPage();
const heading = (of: Page) => of.locator("main h1, main h2").first();
const picture = async (name: string) => {
  if (process.env.PICTURES) await page.screenshot({ path: path.join(process.env.PICTURES, `${name}.png`) });
};

async function step(name: string, work: () => Promise<unknown>) {
  await work();
  console.log(`ok: ${name}`);
}

// A run is called "Push to main" here: the controller knows a commit's subject only from GitHub.

/** The newest run of a branch, once there is one. */
async function newest(branch: string): Promise<{ id: string; state: string }> {
  let found: { id: string; state: string }[] = [];
  await expect
    .poll(async () => (found = ((await json(context, `/api/v1/runs?repository=acme/ledger&branch=${branch}&limit=1`)) as { runs: typeof found }).runs).length, { timeout: 30_000, message: `the push to ${branch} started no run` })
    .toBe(1);
  return found[0]!;
}
const settled = (branch: string, state: string) => expect.poll(async () => (await newest(branch)).state, { timeout: 120_000, message: `the run of ${branch}` }).toBe(state);

let web: Awaited<ReturnType<typeof serving>> | null = null;
let failed = false;
const asked: string[] = [];
const watcher = await context.newPage();
try {
  mkdirSync(at("ssh"), { mode: 0o700 });
  for (const name of ["host", "deploy"]) run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", at("ssh", name)]);
  copyFileSync(at("ssh/deploy.pub"), at("ssh/authorized_keys"));
  writeFileSync(
    at("ssh/sshd_config"),
    ["Port " + sshPort, "ListenAddress 127.0.0.1", "HostKey " + at("ssh/host"), "AuthorizedKeysFile " + at("ssh/authorized_keys"), "PidFile none", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM no", "StrictModes no", ""].join("\n"),
  );
  start("sshd", "/usr/sbin/sshd", ["-D", "-e", "-f", at("ssh/sshd_config")]);
  run("git", ["init", "-q", "--bare", "--initial-branch=main", at("origin.git")]);
  run("git", ["init", "-q", "--initial-branch=main", at("work")]);

  mkdirSync(at("controller"), { mode: 0o700 });
  writeFileSync(at("server.toml"), `data_dir = "${at("controller")}"
log_format = "json"
listen = "127.0.0.1:${linkPort}"
api_listen = "127.0.0.1:${apiPort}"
public_url = "${origin}"

[workers]
releases = "${at("releases")}"
mirror = "https://downloads.example.invalid"
`);
  // Without a release to install nobody gets a command. This one is only named: the worker below is already here.
  mkdirSync(at("releases"));
  const [version] = run(binary, ["--version"]).match(/\d+\.\d+\.\d+[\w.-]*/)!;
  writeFileSync(at("releases/SHA256SUMS"), ["x86_64", "aarch64"].map((arch) => `${"0".repeat(64)}  sentinel-${version}-${arch}-linux-worker.tar.gz\n`).join(""));
  start("controller", binary, ["server", "--config", at("server.toml")]);
  await says("controller", "api_listening");
  web = await serving(webPort, { SENTINEL_API: api });

  const next = () => page.getByRole("button", { name: "Next" }).click();
  await step("a new deployment is set up in the browser", async () => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/setup$/);
    await page.getByLabel("Setup token").fill(readFileSync(at("controller/setup-token"), "utf8").trim());
    await next();
    await page.getByLabel("Email address").fill(ROOT);
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await next();
    await next();
    await page.getByLabel("First organization").fill("acme");
    await next();
    await next();
    await page.getByRole("button", { name: "Create all of this" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Protect your account");
    await page.getByRole("button", { name: "Not now" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Sentinel is ready");
    await page.getByRole("link", { name: "Go to the overview" }).click();
    await expect(heading(page)).toHaveText("Three steps to the first run");
    await picture("first-steps");
  });

  // Stays open and is never loaded again: what it shows, it was told.
  watcher.on("requestfinished", (request) => asked.push(`${((Date.now() - begun) / 1000).toFixed(1)} ${request.method()} ${request.url().replace(origin, "")} ${Math.round(request.timing().responseEnd)}`));
  const begun = Date.now();
  await watcher.goto("/");

  await step("a repository on another Git server is added in the browser", async () => {
    await page.getByRole("link", { name: "Use another Git server" }).click();
    await page.getByLabel("Address").fill(`ssh://${userInfo().username}@127.0.0.1:${sshPort}${at("origin.git")}`);
    await page.getByLabel("Name here").fill("ledger");
    await page.getByLabel("Deploy key").fill(readFileSync(at("ssh/deploy"), "utf8"));
    await page.getByLabel("Host key").fill(`[127.0.0.1]:${sshPort} ${readFileSync(at("ssh/host.pub"), "utf8").trim()}`);
    await page.getByLabel("Runs start").selectOption({ label: "When the Git server reports a push" });
    await page.getByRole("button", { name: "Add repository" }).click();
    // Nothing asks for the password that the setup was given a minute ago.
    await page.getByRole("button", { name: "Allow it and add the repository" }).click();
    await expect(page.getByText(/^SENTINEL_HOOK_SECRET=/)).toBeVisible({ timeout: 30_000 });
    const hook = await page.getByText(/^SENTINEL_(INTAKE_URL|HOOK_SECRET)=/).allTextContents();
    copyFileSync(path.join(import.meta.dirname, "../../examples/hooks/post-receive"), at("origin.git/hooks/post-receive"));
    chmodSync(at("origin.git/hooks/post-receive"), 0o755);
    writeFileSync(at("origin.git/hooks/sentinel-hook.env"), hook.join("\n") + "\n", { mode: 0o600 });
    await page.getByRole("button", { name: "I have stored it" }).click();
    await expect(page.getByRole("heading", { name: "ledger", level: 1 })).toBeVisible();
    await expect(page.getByText("The repository has no commit yet.")).toBeVisible();
    await picture("repository-empty");
    await expect(heading(watcher)).toHaveText("Two steps to the first run", { timeout: 30_000 });
  });

  await step("a worker that is added shows by itself", async () => {
    admin("pool", "create", "--name", "local", "--tenant", "acme");
    mkdirSync(at("worker"), { mode: 0o700 });
    // Whoever has just added a machine looks at one of these two pages and loads neither again.
    const [list, adding] = [await context.newPage(), await context.newPage()];
    await list.goto("/workers");
    await adding.goto("/workers/add");
    await adding.getByRole("radio", { name: "Yes Builds can download" }).check();
    await adding.getByRole("button", { name: "Create command" }).click();
    await expect(heading(adding)).toHaveText("Run this command on the machine");
    const [, enrollment] = (await adding.getByRole("region", { name: "Command that adds the worker" }).innerText()).match(/<<'EOF'\n(.+)\nEOF/)!;
    run(binary, ["worker", "enroll", "--controller-url", api, "--name", "local-1", "--config", at("worker.toml"), "--data-dir", at("worker")], enrollment);
    start("worker", binary, ["worker", "--config", at("worker.toml"), "--log-format", "json"]);
    await says("worker", "executor_ready");
    await expect(heading(watcher)).toHaveText("One step to the first run", { timeout: 30_000 });
    await expect(watcher.getByText("local-1 is ready")).toBeVisible();
    await expect(list.getByRole("link", { name: "local-1" })).toBeVisible({ timeout: 10_000 });
    await expect(heading(adding)).toHaveText("local-1 is ready for jobs", { timeout: 10_000 });
    await expect(watcher.getByText(/has no commit yet/)).toBeVisible({ timeout: 15_000 });
  });

  await step("the first push turns the page into the overview", async () => {
    push("main", "Add the pipeline", { ".sentinel.yml": PASSES, "src/total.rs": SOURCE, "test-output.txt": TEST_OUTPUT });
    await expect(watcher.getByRole("link", { name: "Push to main" })).toBeVisible({ timeout: 60_000 });
    await expect(watcher.getByText("Running now")).toBeVisible();
    await settled("main", "passed");
    await expect(heading(watcher)).toHaveText("Nothing needs you", { timeout: 30_000 });
    // It says that the next push shows up, and was not loaded again since.
    await expect(page.getByRole("row", { name: /main/ })).toBeVisible();
    await expect(page.getByText(/compiles: 1 job/)).toBeVisible();
    await page.goto("/");
    await expect(heading(page)).toHaveText("Nothing needs you");
    await picture("overview-calm");
  });

  await step("pages of one organization follow it while another is chosen, and those of the other hear nothing", async () => {
    // By the same calls as the dialogs of the platform and of the members, which have tests of their own.
    const { user, csrf } = (await json(context, "/api/v1/me")) as { user: string; csrf: string };
    const headers = { "x-sentinel-csrf": csrf, origin };
    for (const [method, address, data] of [
      ["POST", "/api/v1/admin/tenants", { slug: "northwind" }],
      ["PUT", `/api/v1/tenants/northwind/members/${user}`, { role: "admin", reason: "their first administrator" }],
    ] as const) {
      const answer = await context.request.fetch(address, { method, headers, data });
      if (!answer.ok()) throw new Error(`${method} ${address}: ${answer.status()} ${await answer.text()}`);
    }
    const other = await browser.newContext({ baseURL: origin, storageState: await context.storageState() });
    await other.addCookies([{ name: "sentinel-scope", value: "northwind", url: origin }]);
    const [repository, list, elsewhere] = [await other.newPage(), await other.newPage(), await other.newPage()];
    await repository.goto("/repositories?open=acme/ledger");
    await list.goto("/runs?repository=acme/ledger");
    await elsewhere.goto("/runs");
    await expect(repository.getByRole("button", { name: "northwind choose an organization" })).toBeVisible();
    const heard: string[] = [];
    const cookie = (await other.cookies()).map(({ name, value }) => `${name}=${value}`).join("; ");
    const until = new AbortController();
    const stream = await fetch(`${origin}/api/v1/events?tenant=northwind`, { headers: { cookie }, signal: until.signal });
    expect(stream.status).toBe(200);
    const listening = (async () => {
      for await (const piece of stream.body!.pipeThrough(new TextDecoderStream())) heard.push(piece);
    })().catch((error) => until.signal.aborted || Promise.reject(error));
    await page.waitForTimeout(1_000);
    const before = heard.join("");
    push("beside", "Build beside another organization", { ".sentinel.yml": PASSES, "beside.txt": "beside\n" });
    const row = (of: Page) => of.locator("main [data-run]").filter({ hasText: "Push to beside" });
    for (const each of [repository, list]) {
      // A page behind another one lets go of its stream.
      await each.bringToFront();
      await expect(row(each)).toBeVisible({ timeout: 30_000 });
    }
    await settled("beside", "passed");
    for (const each of [repository, list]) await expect(row(each).getByRole("img", { name: "Passed" })).toBeVisible({ timeout: 10_000 });
    await expect(elsewhere.locator("main").getByText("No runs yet")).toBeVisible();
    await expect(elsewhere.locator("body")).not.toHaveText(/acme|ledger/, { useInnerText: true });
    until.abort();
    await listening;
    // Only the signs of life, which come without anything having happened.
    const news = heard.join("").slice(before.length);
    expect(news.split("\n").filter((line) => line && !line.startsWith(":"))).toEqual([]);
    await other.close();
  });

  await step("the list of runs follows a push from its start to its failure", async () => {
    await page.goto("/runs");
    await expect(page.getByRole("link", { name: "Push to main" }).first()).toBeVisible();
    push("round-totals", "Round totals down", { ".sentinel.yml": FAILS });
    await expect(page.getByRole("link", { name: "Push to round-totals" }).first()).toBeVisible({ timeout: 30_000 });
    await settled("round-totals", "failed");
    await expect(page.locator("main").getByText(/a half cent is the customer's/).first()).toBeVisible({ timeout: 30_000 });
    await picture("runs");
  });

  await step("the failed run says why, and its log opens at the line", async () => {
    const { id } = await newest("round-totals");
    await page.goto(`/runs/${id}`);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Push to round-totals");
    const why = page.getByRole("region", { name: "Why it failed" });
    await expect(why.getByRole("heading", { name: /a half cent is the customer's/ })).toBeVisible();
    await expect(why.getByText("src/total.rs:9").first()).toBeVisible();
    await expect(page.getByRole("region", { name: /^Log of/ }).getByText(/panicked at src\/total\.rs:9:9/)).toBeInViewport();
    await picture("run-failed");
    await page.getByRole("link", { name: "Summary" }).click();
    await expect(page.getByRole("treegrid")).toBeVisible();
    await picture("run-summary");
  });

  await step("the logs of a run are one text, and a step has an address", async () => {
    const { id } = await newest("round-totals");
    const file = await context.request.get(`${origin}/runs/${id}/log`);
    expect(file.status()).toBe(200);
    const text = await file.text();
    expect(text).toMatch(/#\d+: Failed\n/);
    expect(text).toMatch(/\n===== .*: Failed, took .* =====\n/);
    expect(text).toMatch(/\n--- .*: Failed, exit code \d+ ---\n/);
    expect(text).toContain("test total::tests::rounds_up ... FAILED");
    const { jobs } = (await json(context, `/api/v1/runs/${id}`)) as { jobs: { id: string; attempt: string; state: string }[] };
    const job = jobs.find(({ state }) => state === "failed")!;
    const { steps } = (await json(context, `/api/v1/attempts/${job.attempt}/steps`)) as { steps: { id: string; outcome: string }[] };
    const wrong = steps.find(({ outcome }) => outcome === "failed")!.id;
    await page.goto(`/runs/${id}/jobs/${job.id}?attempt=${job.attempt}#step-${wrong}`);
    await expect(page.locator(".log-head > [aria-expanded=true]").filter({ hasText: wrong })).toBeInViewport();
  });

  await step("a live log is followed, and its run is canceled from its page", async () => {
    push("soak", "Run until somebody stops it", { ".sentinel.yml": ENDLESS });
    const { id } = await newest("soak");
    await page.goto(`/runs/${id}/summary`);
    await expect(page.getByRole("treegrid").getByRole("row", { name: /^Running soak/ })).toBeVisible({ timeout: 60_000 });
    const attempt = ((await json(context, `/api/v1/runs/${id}`)) as { jobs: { attempt: string }[] }).jobs[0]!.attempt;
    // A browser of its own: one opens six connections to a server without HTTP/2, and each tab in view holds up to four.
    const other = await browser.newContext({ baseURL: origin, storageState: await context.storageState() });
    const log = await other.newPage();
    await log.goto(`/runs/${id}?attempt=${attempt}`);
    const rounds = log.getByRole("region", { name: /^Log of/ });
    await expect(rounds.getByText("round 3", { exact: true })).toBeVisible({ timeout: 30_000 });
    await expect(rounds.getByText("round 8", { exact: true })).toBeVisible({ timeout: 30_000 });
    await expect(async () => {
      await page.getByRole("button", { name: "Cancel run" }).click({ timeout: 500 });
      await expect(page.getByRole("alertdialog")).toBeVisible({ timeout: 500 });
    }).toPass({ timeout: 20_000 });
    await page.getByRole("alertdialog").getByRole("button", { name: "Cancel run" }).click();
    await expect(page).toHaveTitle(/^Canceled: Push to soak/, { timeout: 60_000 });
    await expect(log.getByRole("button", { name: "Following" })).toHaveCount(0, { timeout: 30_000 });
    await other.close();
    await picture("run-canceled");
  });

  await step("a job that asks waits for its answer, goes on with it, and asks again when it runs again", async () => {
    push("ship", "Ship it", { ".sentinel.yml": ASKS });
    const { id } = await newest("ship");
    await page.goto("/");
    const needs = page.getByRole("list", { name: "Needs you" });
    await expect(needs.getByText("Ship the ledger?")).toBeVisible({ timeout: 30_000 });
    await judge([["types", "Approvals", await json(context, "/api/v1/approvals")], ["types", "Run", await json(context, `/api/v1/runs/${id}`)]]);
    await needs.getByRole("link", { name: /Ship the ledger/ }).click();
    const asks = page.getByRole("region", { name: "Waits for approval" });
    await expect(asks.getByRole("heading", { name: "Ship the ledger?" })).toBeVisible();
    await picture("run-asks");
    await asks.getByRole("button", { name: "Approve ship" }).click();
    await expect(asks).toHaveCount(0);
    await expect(page).toHaveTitle(/^Passed: Push to ship/, { timeout: 60_000 });
    await expect(page.getByText(/^Ship the ledger\? Approved by/)).toBeVisible();
    await page.getByRole("button", { name: "Run job again" }).click();
    await asks.getByRole("button", { name: "Refuse ship" }).click({ timeout: 30_000 });
    const dialog = page.getByRole("alertdialog");
    await dialog.getByLabel("Why").fill("Once is enough");
    await dialog.getByRole("button", { name: "Refuse" }).click();
    await expect(page).toHaveTitle(/^Canceled: Push to ship/, { timeout: 30_000 });
    await expect(page.getByText(/^Ship the ledger\? Refused by .*: Once is enough$/)).toBeVisible();
  });

  await step("the queue names what nobody has", async () => {
    await page.goto("/queue");
    push("render", "Render the brochure", { ".sentinel.yml": NOWHERE });
    await expect(page.locator("main").getByText("Push to render").first()).toBeVisible({ timeout: 30_000 });
    await expect(page.locator("main").getByText(/no worker has the label/).first()).toBeVisible();
    await picture("queue");
    await page.goto("/");
    await expect(heading(page)).toHaveText(/^One job has nowhere to run/);
    await expect(heading(watcher)).toHaveText(/^One job has nowhere to run/, { timeout: 30_000 });
    await picture("overview");
  });

  await step("what people get wrong names its cause and its remedy", async () => {
    // Docker Hub answers alike for an image that is private and for one that does not exist.
    push("no-image", "Name an image nobody has", { ".sentinel.yml": PASSES.replace(BUSYBOX, "docker.io/library/sentinel-has-no-such-image:1") });
    push("no-tag", "Name a tag that is not there", { ".sentinel.yml": PASSES.replace(BUSYBOX, "docker.io/library/busybox:0.0.0-none") });
    push("no-digest", "Pin an image that is not there", { ".sentinel.yml": PASSES.replace(/sha256:[0-9a-f]+/, `sha256:${"a1".repeat(32)}`) });
    push("no-secret", "Use a secret that nobody set", { ".sentinel.yml": PASSES.replace("    steps:\n", "    secrets: [DEPLOY_TOKEN]\n    steps:\n").replace("        run:", "        secrets: [DEPLOY_TOKEN]\n        run:") });
    const ended = async (branch: string) => {
      for (const until = Date.now() + 120_000; Date.now() < until; await page.waitForTimeout(500)) {
        const { runs } = (await json(context, `/api/v1/runs?repository=acme/ledger&branch=${branch}&limit=1`)) as { runs: { id: string; finished_ms: number | null }[] };
        if (runs[0]?.finished_ms) return runs[0].id;
      }
      throw new Error(`the run of ${branch} did not end`);
    };
    await page.goto(`/runs/${await ended("no-secret")}`);
    await page.getByRole("heading", { name: "The secret DEPLOY_TOKEN is not set for this job" }).waitFor();
    await page.getByRole("link", { name: "Open the secrets" }).waitFor();
    await picture("no-secret");
    await page.goto(`/runs/${await ended("no-digest")}`);
    await page.getByRole("region", { name: "Why it failed" }).waitFor();
    await page.getByRole("heading", { name: "The registry does not have this image" }).waitFor();
    await picture("no-digest");

    // A shell without input ends at once, so this service does not last as long as the job.
    push("no-service", "Lose a service", { ".sentinel.yml": PASSES.replace("    steps:\n", `    services: {database: {image: ${BUSYBOX}}}\n    steps:\n`).replace(/run: .*/, `run: "sleep 2; echo 'Error: could not connect to the database'; exit 1"`) });
    await page.goto(`/runs/${await ended("no-service")}`);
    await page.getByText("The service database ended before the job did.").waitFor();
    await page.getByRole("heading", { name: "could not connect to the database" }).waitFor();
    await page.getByRole("button", { name: "See its log" }).click();
    await page.getByText("--- service database: ended with 0", { exact: true }).waitFor();
    await picture("no-service");

    // These two have no run to open: the overview and the repository say it.
    await page.goto("/");
    await page.getByRole("listitem").filter({ hasText: "has no tag" }).getByRole("link", { name: "acme/ledger" }).click();
    await page.getByRole("region", { name: "What did not start" }).getByText(/has no tag `0\.0\.0-none` of it/).waitFor();
    await picture("no-tag");
    await page.getByRole("link", { name: "See everything that came" }).click();
    await page.getByText(/no such public image; a private one needs `registry_auth`/).waitFor();
    await picture("settings");
  });

  await step("a run is started by hand with its inputs, and goes again as a whole", async () => {
    push("by-hand", "Ship by hand", { ".sentinel.yml": BY_HAND });
    await page.goto("/repositories?open=acme/ledger");
    const form = page.getByRole("dialog", { name: "Start a run of ledger" });
    await expect(async () => {
      await page.getByRole("button", { name: "Start a run" }).click({ timeout: 500 });
      await expect(form).toBeVisible({ timeout: 1000 });
    }).toPass({ timeout: 20_000 });
    await expect(form.getByText(/^No pipeline on main is started by hand/)).toBeVisible({ timeout: 30_000 });
    await form.getByRole("button", { name: /^Branch/ }).click();
    await expect(page.getByRole("combobox", { name: "Find the branch" })).toBeFocused();
    await page.keyboard.type("by-h");
    await expect(page.getByRole("option", { name: "by-hand" })).toBeVisible();
    await page.keyboard.press("Enter");
    await form.getByLabel("target").selectOption("staging", { timeout: 30_000 });
    await picture("start-a-run");
    await form.getByRole("button", { name: "Start the run" }).click();
    await expect(page).toHaveURL(/\/runs\/run_/, { timeout: 30_000 });
    await expect(page.getByText("shipping to staging").first()).toBeVisible({ timeout: 90_000 });
    await settled("by-hand", "passed");
    await page.getByRole("button", { name: "Run again" }).click({ timeout: 30_000 });
    await page.getByRole("alertdialog").getByRole("button", { name: "Run again" }).click();
    await expect.poll(async () => (await newest("by-hand")).state, { timeout: 30_000 }).not.toBe("passed");
    await settled("by-hand", "passed");
  });

  await step("the pages of the organization, the worker and the platform open", async () => {
    await page.goto("/organizations/acme/members");
    await expect(page.locator("main").getByText(/admin/i).first()).toBeVisible();
    await picture("members");
    await page.goto("/repositories?open=acme/ledger&tab=settings");
    await expect(page.getByRole("row", { name: /render/ })).toBeVisible();
    await picture("repository");
    for (const address of ["/workers", "/history?repo=acme/ledger", "/history/flaky?repo=acme/ledger", "/history/search?repo=acme/ledger&q=round", ...["", "/invitations", "/repositories", "/secrets", "/service-accounts", "/storage", "/runner", "/activity"].map((each) => "/organizations/acme" + each), ...["", "/applications", "/registration", "/pools", "/storage", "/audit"].map((each) => "/platform" + each), "/account", "/setup/github"]) {
      const answer = await page.goto(address);
      expect(answer?.status(), address).toBe(200);
      await expect(page.getByRole("heading", { level: 1 }), address).toBeVisible();
      await expect(page.locator("main").getByText(/could not (be )?read/i), address).toHaveCount(0);
    }
  });

  await step("every response has the shape its type says", contract);

  // The last, because the others read the runs of a default branch that passes.
  await step("a pass on another branch does not hide that the default branch fails", async () => {
    // No hook names the default branch: the controller asked the Git server.
    const stands = async () => {
      const { repositories } = (await json(context, "/api/v1/repositories/summary?tenant=acme")) as { repositories: { branch: string | null; state: string | null }[] };
      return repositories.map(({ branch, state }) => [branch, state]);
    };
    await expect.poll(stands, { timeout: 30_000 }).toEqual([["main", "passed"]]);
    push("main", "Break the default branch", { ".sentinel.yml": FAILS });
    await settled("main", "failed");
    push("beside-it", "Pass beside it", { ".sentinel.yml": PASSES, "beside.txt": "again\n" });
    await settled("beside-it", "passed");
    expect(await stands()).toEqual([["main", "failed"]]);
    await page.goto("/");
    await expect(page.getByRole("complementary").getByRole("img", { name: "main: failed" }).or(page.getByRole("navigation").getByRole("img", { name: "main: failed" })).first()).toBeVisible();
  });
  expect(errors).toEqual([]);
} catch (error) {
  failed = true;
  console.error(error instanceof Error ? error.stack!.slice(0, 2000) : error);
  console.error(asked.slice(-60).join("\n"), "\n", (await watcher.locator("main").innerText()).slice(0, 1500));
  console.error(JSON.stringify(await json(context, "/api/v1/runs?limit=2").catch(String)).slice(0, 1500));
  console.error(`The page was ${page.url()} and said:
${(await page.locator("body").innerText().catch(() => "")).slice(0, 3000)}`);
  if (errors.length) console.error("Errors of the pages:", errors);
  for (const { name } of children) console.error(`--- the end of ${name}.log
${readFileSync(at(`${name}.log`), "utf8").split("\n").slice(-12).map((line) => line.slice(0, 300)).join("\n")}`);
  await page.screenshot({ path: path.join(process.env.PICTURES ?? dir, "failed.png") }).catch(() => {});
}
if (process.env.KEEP && !failed) {
  console.log(`${origin}  (${ROOT}, ${PASSWORD}), until this is interrupted`);
  await new Promise((resolve) => process.once("SIGINT", resolve));
}
over = true;
await browser.close();
web?.stop();
// The worker first: it ends its jobs and says so.
for (const { process: child } of children.reverse()) {
  if (child.exitCode !== null || child.signalCode !== null) continue;
  const ended = new Promise((resolve) => child.once("exit", resolve));
  child.kill("SIGTERM");
  await Promise.race([ended, new Promise((resolve) => setTimeout(resolve, 30_000).unref())]);
  child.kill("SIGKILL");
}
// Files that a job wrote belong to its own user ids, so only Podman can remove them.
if (existsSync(dir)) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    run("podman", ["unshare", "rm", "-rf", dir]);
  }
}
process.exit(failed ? 1 : 0);

async function contract() {
  const of = async (branch: string) => {
    const { id } = await newest(branch);
    const { jobs } = (await json(context, `/api/v1/runs/${id}`)) as { jobs: { name: string; attempt: string | null }[] };
    return { id, attempt: jobs.findLast(({ attempt }) => attempt)?.attempt, build: jobs.find(({ name }) => name === "build")?.attempt };
  };
  const [good, bad, stopped, waiting, refused] = [await of("main"), await of("round-totals"), await of("soak"), await of("render"), await of("ship")];
  const { artifacts } = (await json(context, `/api/v1/runs/${good.id}/artifacts`)) as { artifacts: { id: string }[] };
  const repo = "/tenants/acme/repos/ledger";
  const reads: [module: string, type: string, path: string][] = [
    ["types", "Me", "/me"],
    ["types", "Tenants", "/tenants"],
    ["types", "Startable", `${repo}/start?branch=by-hand`],
    ["types", "Repositories", "/tenants/acme/repos"],
    ["types", "RunPage", "/runs?limit=10"],
    ["types", "RunPage", "/runs?tenant=acme&limit=2"],
    ["types", "RunHistogram", "/runs/histogram"],
    ["types", "RepositoriesSummary", "/repositories/summary"],
    ...[good, bad, stopped, waiting, refused].flatMap(({ id }): [string, string, string][] => [
      ["types", "Run", `/runs/${id}`],
      ["types", "RunSnapshot", `/runs/${id}/wait`],
      ["types", "Pipeline", `/runs/${id}/pipeline`],
      ["types", "Artifacts", `/runs/${id}/artifacts`],
    ]),
    ["types", "ArtifactDetail", `/runs/${good.id}/artifacts/${artifacts[0]!.id}`],
    ...[good, bad, stopped].flatMap(({ attempt }): [string, string, string][] => [
      ["types", "AttemptSteps", `/attempts/${attempt}/steps`],
      ["types", "AttemptCaches", `/attempts/${attempt}/summary`],
      ["types", "LogPage", `/attempts/${attempt}/logs?limit=3`],
      ["types", "LogOutline", `/attempts/${attempt}/logs/outline`],
    ]),
    ["types", "Failure", `/attempts/${bad.attempt}/failure?budget=6144&limit=10`],
    ["types", "LogMatches", `/attempts/${bad.attempt}/logs/search?q=total&limit=2`],
    ["types", "SourceExcerpt", `/attempts/${bad.attempt}/source?path=src/total.rs&line=9`],
    ["work", "Queue", "/queue?tenant=acme"],
    ["work", "Workers", "/workers?tenant=acme"],
    ["work", "Durations", `${repo}/durations?runs=25`],
    ["work", "Comparison", `${repo}/compare?base=${good.build}&head=${bad.build}`],
    ["work", "FlakyTests", `${repo}/flakes?days=14`],
    ["work", "RepositoryMatches", `${repo}/logs/search?q=round&limit=2`],
    ["sources", "Source", `${repo}/source`],
    ["sources", "Deliveries", `${repo}/deliveries?limit=5`],
    ["sources", "PipelineState", `${repo}/pipeline`],
    ["administration", "Members", "/tenants/acme/members"],
    ["administration", "Hosts", "/admin/workers"],
    ["administration", "Pools", "/admin/pools"],
  ];
  const parts = "active,pending,failed,mine,approvals,day,repositories,queue,workers,care,hosts";
  await judge([
    ...(await Promise.all(reads.map(async ([module, type, where]): Promise<Answer> => [module, type, await json(context, `/api/v1${where}`)]))),
    ["aggregate", "Work", await json(context, `/aggregate/work?of=${parts}&org=acme&admin=acme`)],
    ...(await Promise.all([good.id, bad.id].flatMap((id) => [["RunOpening", `/aggregate/run/${id}`], ["RunDetails", `/aggregate/run/${id}/summary`]] as const).map(async ([type, at]): Promise<Answer> => ["aggregate", type, await json(context, at)]))),
    ...(await events(context, origin, `/runs/${bad.id}/events`, "finished")).map(([name, data]): Answer => ["types", { status: "StatusEvent", run: "RunEvent", finished: "RunEvent" }[name]!, JSON.parse(data)]),
  ]);
}
