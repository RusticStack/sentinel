/**
 * The interface against a real controller, which the fake cannot vouch for: `node test/real.ts <config.json>`, run by
 * `crates/sentinel-api/tests/web_browser.rs` with the fixture's ids. It checks two things: that every response the
 * interface reads has the shape `src/api/types.ts` says, and that the main pages work on them.
 */
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { chromium, expect } from "@playwright/test";

interface Config {
  origin: string;
  username: string;
  password: string;
  run: string;
  failed_attempt: string;
  live_attempt: string;
  bulk: string;
  bulk_attempt: string;
  bulk_lines: number;
}

const config: Config = JSON.parse(await readFile(process.argv[2]!, "utf8"));
const { origin, run } = config;
const web = path.join(import.meta.dirname, "..");

/** The type of each stream event's data. */
const EVENTS: Record<string, string> = { status: "StatusEvent", run: "RunEvent", finished: "RunEvent", frames: "FramesEvent", complete: "CompleteEvent" };

const browser = await chromium.launch();
const context = await browser.newContext({ baseURL: origin });
const page = await context.newPage();
const errors: string[] = [];
page.on("pageerror", (error) => errors.push(error.message));
page.on("console", (message) => message.type() === "error" && errors.push(message.text()));

async function step(name: string, work: () => Promise<unknown>) {
  await work();
  console.log(`ok: ${name}`);
}

try {
  await step("signing in leads to the page that was wanted", async () => {
    await page.goto(`/runs/${run}`);
    await page.getByLabel("User name").fill(config.username);
    await page.getByLabel("Password").fill(config.password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL(`${origin}/runs/${run}`);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Running");
  });
  await step("every response has the shape its type says", contract);
  await step("the run page explains the failure", async () => {
    await expect(page.getByRole("heading", { name: "Why beta failed" })).toBeVisible();
    await expect(page.getByText("Step unit failed with exit code 1.")).toBeVisible();
    await expect(page.getByRole("link", { name: "acme/app" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  });
  await step("the feed holds both repositories", async () => {
    await page.goto("/");
    await expect(page.getByRole("link", { name: "acme/web" })).toBeVisible();
    await expect(page.getByRole("link", { name: "acme/app" }).first()).toBeVisible();
    await expect(page.getByText("Pull request #42").first()).toBeAttached();
  });
  await step("a live log is followed", async () => {
    await page.goto(`/runs/${run}/logs/${config.live_attempt}`);
    const last = page.locator(".log-row", { hasText: /^\d*live line \d+$/ }).last();
    await expect(last).toBeVisible();
    const before = await last.textContent();
    await expect(last).not.toHaveText(before!);
  });
  await step("a log that was let go of goes on where it stopped", async () => {
    const turn = (state: string) =>
      page.evaluate((state) => {
        Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
        document.dispatchEvent(new Event("visibilitychange"));
      }, state);
    const again = page.waitForRequest((request) => request.url().endsWith("/logs/stream"), { timeout: 30_000 });
    await turn("hidden");
    await page.waitForTimeout(6000);
    const newest = async () => Number((await page.locator(".log-row .log-text").allTextContents()).map((text) => text.match(/^live line (\d+)$/)?.[1] ?? 0).sort((a, b) => Number(a) - Number(b)).at(-1));
    const before = await newest();
    await page.waitForTimeout(1000);
    expect(await newest()).toBe(before);
    await turn("visible");
    expect(Number((await (await again).allHeaders())["last-event-id"])).toBeGreaterThan(0);
    await expect.poll(newest).toBeGreaterThan(before);
    const held = (await page.locator(".log-row .log-text").allTextContents()).flatMap((text) => text.match(/^live line (\d+)$/)?.[1] ?? []).map(Number).sort((a, b) => a - b);
    expect(held.every((number, i) => !i || number === held[i - 1]! + 1)).toBe(true);
  });
  await step("a gap is marked", async () => {
    await page.goto(`/runs/${run}/logs/${config.failed_attempt}`);
    await page.getByRole("button", { name: "First line" }).click();
    await expect(page.getByText(/^Frame \d+ was never stored$/)).toBeVisible();
  });
  await step("the far end of a large log, and one line in it, are a step away", async () => {
    await page.goto(`/runs/${config.bulk}/logs/${config.bulk_attempt}`);
    await expect(page.getByText("preparing", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Last line" }).click();
    await expect(page.locator(".log-row", { hasText: "needle-7f3a" })).toBeVisible();
    await page.getByRole("button", { name: "First line" }).click();
    await page.getByRole("searchbox").fill("needle-7f3a");
    const find = page.getByRole("button", { name: /^(Find|Search the rest of the log)$/ }).last();
    // The controller reads a bounded stretch of the log per request, and the page a bounded number of those per press.
    for (let i = 0; i < 20 && !(await page.getByText("1 of 1").isVisible()); i++) {
      await expect(page.getByText("Searching…")).toHaveCount(0, { timeout: 60_000 });
      if (await page.getByText("1 of 1").isVisible()) break;
      await find.click();
    }
    await expect(page.getByRole("region", { name: "Selected line" })).toContainText("the one line worth finding");
  });
  await step("a job runs again", async () => {
    await page.goto(`/runs/${run}`);
    await page.getByRole("button", { name: "Run again beta" }).click();
    await expect(page.getByText("beta is running again.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Cancel beta" })).toBeVisible();
  });
  await step("the pages for working and administering open", async () => {
    for (const [address, heading] of [
      ["/queue", "Queue"],
      ["/workers", "Workers"],
      ["/history?repo=acme/app", "Job durations"],
      ["/history/flaky?repo=acme/app", "Flaky tests"],
      ["/history/search?repo=acme/app&q=line", "Log search"],
      ...["members", "invitations", "repositories", "repositories/app", "secrets", "secrets?repo=app", "service-accounts", "storage", "runner", "activity"].map((section) => [`/organizations/acme/${section}`, "acme"]),
      ...["", "/applications", "/registration", "/pools", "/storage", "/audit"].map((section) => [`/platform${section}`, "Platform"]),
    ] as [string, string][]) {
      await page.goto(address);
      await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
      await expect(page.getByRole("status").filter({ hasText: /^Reading/ })).toHaveCount(0);
      await expect(page.getByText(/Could not read/)).toHaveCount(0);
    }
  });
  await step("a change asks for a proof and is made", async () => {
    await page.goto("/platform/registration");
    await page.getByRole("radio", { name: "Nobody new" }).check();
    await page.getByRole("button", { name: "Save policy" }).click();
    const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
    await proof.getByLabel("Your password").fill(config.password);
    await proof.getByRole("button", { name: "Confirm" }).click();
    await expect(page.getByText("The policy is saved.")).toBeVisible();
  });
  await step("a machine's command is given out, followed and withdrawn", async () => {
    await page.goto("/workers/add");
    await page.getByLabel("Name").fill("build-9");
    const [answer] = await Promise.all([
      page.waitForResponse((response) => response.request().method() === "POST" && response.url().endsWith("/admin/worker-enrollments")),
      page.getByRole("button", { name: "Create the command" }).click(),
    ]);
    expect(answer.status()).toBe(201);
    const issued = (await answer.json()) as { id: string };
    await expect(page.getByRole("region", { name: "Command that adds the worker" })).toContainText("--name build-9");
    await expect(page.getByText("Waiting for you to run the command")).toBeVisible();
    await judge([
      ["administration", "IssuedEnrollment", issued],
      ["administration", "EnrollmentDetail", await json(`/api/v1/admin/worker-enrollments/${issued.id}`)],
      ["administration", "Enrollments", await json("/api/v1/admin/worker-enrollments")],
    ]);
    await page.getByRole("button", { name: /^Withdraw/ }).click();
    await expect(page.getByText("The command was withdrawn. No machine was added.")).toBeVisible();
  });
  await step("a secret is set, connected and deleted", async () => {
    await page.goto("/organizations/acme/secrets?repo=app");
    await page.getByLabel("Name", { exact: true }).fill("WEB_TEST");
    await page.getByLabel("Value", { exact: true }).fill("not a real secret");
    await page.getByRole("button", { name: "Set secret" }).click();
    await expect(page.getByText("WEB_TEST is set.")).toBeVisible();
    await page.getByLabel("Secret", { exact: true }).selectOption("WEB_TEST");
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(page.getByText("WEB_TEST is connected.")).toBeVisible();
    await page.getByRole("button", { name: "Delete WEB_TEST" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete secret" }).click();
    await expect(page.getByText("Deleted. Its value is destroyed.")).toBeVisible();
  });
  await step("a repository's limits are set and taken back", async () => {
    await page.goto("/organizations/acme/storage?edit=app");
    await page.getByLabel("Keep logs, days").fill("0.5");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(page.getByText("The limits of app are saved.")).toBeVisible();
    await page.reload();
    await expect(page.getByLabel("Keep logs, days")).toHaveValue("0.5");
    await page.getByLabel("Keep logs, days").fill("");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(page.getByText("The limits of app are saved.")).toBeVisible();
  });
  await step("a password change is refused for what it is, and a new address waits for its link", async () => {
    await page.goto("/account");
    const password = page.getByRole("region", { name: "Password" });
    await password.getByLabel("Current password").fill("not the password");
    await password.getByLabel("New password").fill("twelve unrelated otters");
    await password.getByRole("button", { name: "Change password" }).click();
    await expect(password.getByText("That is not your current password.")).toBeVisible();
    const email = page.getByRole("region", { name: "Email address" });
    await email.getByRole("textbox").fill("root@example.com");
    await email.getByRole("button", { name: /address$/ }).click();
    await expect(email.getByText("root@example.com").first()).toBeVisible();
    await expect(email.getByText("not confirmed")).toBeVisible();
  });
  await step("an authenticator app is set up, and a cold change asks for it", async () => {
    const section = page.getByRole("region", { name: "Authenticator app" });
    await section.getByLabel("Your password").fill(config.password);
    await section.getByRole("button", { name: "Set up an app" }).click();
    const key = (await section.getByText(/^([A-Z2-7]{4} )+[A-Z2-7]{1,4}$/).textContent())!.replaceAll(" ", "");
    await section.getByLabel("Code from the app").fill(totp(key));
    await section.getByRole("button", { name: "Turn it on" }).click();
    const codes = page.getByRole("dialog", { name: "Save your recovery codes" });
    const recovery = (await codes.getByRole("listitem").first().textContent())!;
    await codes.getByRole("button", { name: "I have stored them" }).click();
    await expect(section.getByText("10 recovery codes left.")).toBeVisible();

    // A session that has just begun has proved nothing beyond the password.
    await context.clearCookies();
    await page.goto("/account");
    await page.getByLabel("User name").fill(config.username);
    await page.getByLabel("Password").fill(config.password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await section.getByRole("button", { name: "Replace the codes" }).click();
    await page.getByRole("button", { name: "Use a recovery code instead" }).click();
    await page.getByLabel("Recovery code").fill(recovery);
    await page.getByRole("button", { name: "Confirm", exact: true }).click();
    const fresh = page.getByRole("dialog", { name: "Your new recovery codes" });
    await expect(fresh.getByRole("listitem")).toHaveCount(10);
    await fresh.getByRole("button", { name: "I have stored them" }).click();
  });
  await step("the links' pages say what a wrong link is", async () => {
    await page.goto(`/verify-email#token=${"0a".repeat(32)}`);
    await page.getByRole("button", { name: "Confirm my address" }).click();
    await expect(page.getByRole("heading", { name: "This link cannot be used" })).toBeVisible();
    await page.goto(`/invitations/accept#token=sntl_${"0a".repeat(32)}`);
    await page.getByRole("button", { name: "Accept the invitation" }).click();
    await expect(page.getByRole("heading", { name: "This invitation cannot be used" })).toBeVisible();
    await page.goto("/setup/github");
    await expect(page.getByRole("heading", { name: "GitHub App", level: 1 })).toBeVisible();
    await page.goto("/setup");
    await expect(page.getByRole("heading", { name: "Sentinel is set up" })).toBeVisible();
    await page.goto("/");
  });
  await step("signing out ends the session", async () => {
    await page.getByRole("button", { name: config.username }).click();
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByText("You are signed out.")).toBeVisible();
    await page.goto("/");
    await expect(page).toHaveURL(/\/login/);
  });
  expect(errors.filter((message) => !message.startsWith("Failed to load resource"))).toEqual([]);
} finally {
  await browser.close();
}

/** The code an authenticator app shows for `key` now (RFC 6238: SHA-1, 30 s, 6 digits). */
function totp(key: string): string {
  const bits = [...key].map((letter) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(letter).toString(2).padStart(5, "0")).join("");
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac("sha1", Buffer.from(bits.match(/.{8}/g)!.map((byte) => Number.parseInt(byte, 2)))).update(counter).digest();
  return String((mac.readUInt32BE(mac.at(-1)! & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/**
 * Writes the real responses down as literals that must satisfy their types, and lets the compiler judge. A literal is
 * checked in both directions: a field the type lacks is as much an error as one the response lacks.
 */
async function contract() {
  const artifacts = (await json(`/api/v1/runs/${run}/artifacts`)) as { artifacts: { id: string }[] };
  const reads: [type: string, path: string][] = [
    ["Me", "/me"],
    ["Tenants", "/tenants"],
    ["Health", "/health"],
    ["Security", "/me/security"],
    ["Grants", "/grants"],
    ["SetupStatus", "/setup"],
    ["GithubApp", "/github/app"],
    ["Repositories", "/tenants/acme/repos"],
    ["RunPage", "/runs?limit=2"],
    ["RunPage", "/tenants/acme/repos/app/runs?limit=2"],
    ["Run", `/runs/${run}`],
    ["RunSnapshot", `/runs/${run}/wait`],
    ["Pipeline", `/runs/${run}/pipeline`],
    ["Artifacts", `/runs/${run}/artifacts`],
    ["ArtifactDetail", `/runs/${run}/artifacts/${artifacts.artifacts[0]!.id}`],
    ["AttemptSteps", `/attempts/${config.failed_attempt}/steps`],
    ["AttemptSteps", `/attempts/${config.live_attempt}/steps`],
    ["AttemptCaches", `/attempts/${config.failed_attempt}/summary`],
    ["AttemptCaches", `/attempts/${config.live_attempt}/summary`],
    ["Failure", `/attempts/${config.failed_attempt}/failure?budget=6144&limit=10`],
    ["LogPage", `/attempts/${config.failed_attempt}/logs?limit=3`],
    ["LogPage", `/attempts/${config.failed_attempt}/logs?line=9007199254740991&limit=1`],
    ["LogMatches", `/attempts/${config.failed_attempt}/logs/search?q=TestNoise1&limit=2`],
  ];
  // The shapes of `work.ts`, `administration.ts` and `sources.ts`.
  const repo = "/tenants/acme/repos/app";
  const work: [type: string, path: string][] = [
    ["Queue", "/queue?tenant=acme"],
    ["Workers", "/workers?tenant=acme"],
    ["Sync", "/tenants/acme/sync"],
    ["Durations", `${repo}/durations?runs=25`],
    ["Durations", `${repo}/durations?runs=25&job=beta`],
    ["Comparison", `${repo}/compare?base=${config.failed_attempt}&head=${config.failed_attempt}`],
    ["FlakyTests", `${repo}/flakes?days=14`],
    ["RepositoryMatches", `${repo}/logs/search?q=line&limit=2`],
  ];
  const administration: [type: string, path: string][] = [
    ["Organization", "/tenants/acme/settings"],
    ["Members", "/tenants/acme/members"],
    ["Invitations", "/tenants/acme/invitations"],
    ["Secrets", "/tenants/acme/secrets"],
    ["SecretBindings", "/tenants/acme/secret-bindings?repo=app"],
    ["Storage", "/tenants/acme/storage"],
    ["RunnerMode", "/tenants/acme/runner-mode"],
    ["OrganizationAudit", "/tenants/acme/audit"],
    ["PlatformTenants", "/admin/tenants"],
    ["Applications", "/admin/registrations"],
    ["AdmissionPolicy", "/admin/policy"],
    ["Pools", "/admin/pools"],
    ["Hosts", "/admin/workers"],
    ["WorkerSetup", "/admin/worker-setup"],
    ["Enrollments", "/admin/worker-enrollments"],
    ["PlatformStorage", "/admin/storage"],
    ["Backups", "/admin/backups"],
    ["PlatformAudit", "/admin/audit?limit=5"],
  ];
  const sources: [type: string, path: string][] = [
    ["Source", `${repo}/source`],
    ["Installations", "/tenants/acme/github/installations"],
    ["Deliveries", `${repo}/deliveries?limit=5`],
  ];
  const read = (module: string, list: [string, string][]) => Promise.all(list.map(async ([type, at]): Promise<Answer> => [module, type, await json(`/api/v1${at}`)]));
  const told = [
    ...(await events(`/runs/${run}/events`, "run")),
    ...(await events(`/runs/${config.bulk}/events`, "finished")),
    ...(await events(`/attempts/${config.failed_attempt}/logs/stream`, "complete")),
  ];
  await judge([
    ...(await read("types", reads)),
    ...(await read("work", work)),
    ...(await read("administration", administration)),
    ...(await read("sources", sources)),
    ["aggregate", "RunDetails", await json(`/aggregate/run/${run}`)],
    ...told.map(([name, data]): Answer => ["types", EVENTS[name]!, JSON.parse(data)]),
  ]);
}

type Answer = [module: string, type: string, value: unknown];

async function judge(answers: Answer[]) {
  const source = answers.map(([module, type, value]) => `(${JSON.stringify(value, null, 1)}) satisfies import("../../src/api/${module}.ts").${type};`).join("\n");
  const into = path.join(web, ".next/contract");
  await mkdir(into, { recursive: true });
  await writeFile(path.join(into, "responses.ts"), `export {};\n${source}\n`);
  await writeFile(path.join(into, "tsconfig.json"), JSON.stringify({ extends: "../../tsconfig.json", include: ["responses.ts"], exclude: [], compilerOptions: { incremental: false, plugins: [] } }));
  const checked = spawnSync(process.execPath, [path.join(web, "node_modules/typescript/bin/tsc"), "-p", into], { encoding: "utf8", timeout: 120_000 });
  if (checked.status !== 0) throw new Error(`a response does not match its type:\n${checked.stdout}${checked.stderr}`);
}

/** The first events of a stream, up to one called `last`. */
async function events(at: string, last: string): Promise<[name: string, data: string][]> {
  const cookie = (await context.cookies()).map(({ name, value }) => `${name}=${value}`).join("; ");
  const response = await fetch(`${origin}/api/v1${at}`, { headers: { cookie }, signal: AbortSignal.timeout(20_000) });
  if (response.headers.get("content-type") !== "text/event-stream") throw new Error(`${at}: status ${response.status}`);
  let text = "";
  for await (const piece of response.body!.pipeThrough(new TextDecoderStream())) {
    text += piece;
    const found = [...text.matchAll(/event: (.+)\n(?:id: .+\n)?data: (.+)\n\n/g)].map(([, name, data]): [string, string] => [name!, data!]);
    const end = found.findIndex(([name]) => name === last);
    if (end >= 0) return found.slice(0, end + 1);
  }
  throw new Error(`${at}: no ${last} event came`);
}

async function json(at: string): Promise<unknown> {
  const response = await context.request.get(at);
  if (!response.ok()) throw new Error(`${at}: status ${response.status()}`);
  return response.json();
}
