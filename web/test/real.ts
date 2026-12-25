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
  await step("a cut connection loses and repeats nothing", async () => {
    await context.setOffline(true);
    await expect(page.getByText("The controller does not answer.")).toBeVisible({ timeout: 60_000 });
    await context.setOffline(false);
    await expect(page.getByText("Live. New lines appear at the end.")).toBeVisible({ timeout: 30_000 });
    const shown = await page.locator(".log-row", { hasText: /^\d*live line \d+$/ }).locator(".log-text").allTextContents();
    const numbers = shown.map((text) => Number(text.match(/\d+$/)![0])).sort((a, b) => a - b);
    expect(numbers.every((number, i) => !i || number === numbers[i - 1]! + 1)).toBe(true);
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
      ...["members", "invitations", "repositories", "repositories/app", "secrets", "secrets?repo=app", "service-accounts", "storage", "runner", "sync", "activity"].map((section) => [`/organizations/acme/${section}`, "acme"]),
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
    await codes.getByLabel("I have saved them").check();
    await codes.getByRole("button", { name: "Done" }).click();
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
    await fresh.getByLabel("I have saved them").check();
    await fresh.getByRole("button", { name: "Done" }).click();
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
  // The shapes of `work.ts` and `administration.ts`. What only a controller that serves workers' archives answers is not here.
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
    ["Source", `${repo}/source`],
    ["Secrets", "/tenants/acme/secrets"],
    ["SecretBindings", "/tenants/acme/secret-bindings?repo=app"],
    ["Storage", "/tenants/acme/storage"],
    ["RunnerMode", "/tenants/acme/runner-mode"],
    ["OrganizationAudit", "/tenants/acme/audit"],
    ["PlatformTenants", "/admin/tenants"],
    ["Applications", "/admin/registrations"],
    ["AdmissionPolicy", "/admin/policy"],
    ["Pools", "/admin/pools"],
    ["PlatformStorage", "/admin/storage"],
    ["Backups", "/admin/backups"],
    ["PlatformAudit", "/admin/audit?limit=5"],
  ];
  const names = (list: [string, string][]) => [...new Set(list.map(([type]) => type))].join(", ");
  const literals = await Promise.all([...reads, ...work, ...administration].map(async ([type, at]) => `// ${at}\n(${JSON.stringify(await json(`/api/v1${at}`), null, 1)}) satisfies ${type};`));
  const details = await json(`/aggregate/run/${run}`);
  const told = [
    ...(await events(`/runs/${run}/events`, "run")),
    ...(await events(`/runs/${config.bulk}/events`, "finished")),
    ...(await events(`/attempts/${config.failed_attempt}/logs/stream`, "complete")),
  ];
  const source = [
    `import type { ${names(reads)} } from "../../src/api/types.ts";`,
    `import type { ${names(work)} } from "../../src/api/work.ts";`,
    `import type { ${names(administration)} } from "../../src/api/administration.ts";`,
    'import type { CompleteEvent, FramesEvent, RunEvent, StatusEvent } from "../../src/api/types.ts";',
    'import type { RunDetails } from "../../src/api/aggregate.ts";',
    ...literals,
    `(${JSON.stringify(details, null, 1)}) satisfies RunDetails;`,
    ...told.map(([name, data]) => `(${data}) satisfies ${EVENTS[name]};`),
  ].join("\n");
  const into = path.join(web, ".next/contract");
  await mkdir(into, { recursive: true });
  await writeFile(path.join(into, "responses.ts"), source);
  await writeFile(path.join(into, "tsconfig.json"), JSON.stringify({ extends: "../../tsconfig.json", include: ["responses.ts"], exclude: [], compilerOptions: { incremental: false, plugins: [] } }));
  const checked = spawnSync(process.execPath, [path.join(web, "node_modules/typescript/bin/tsc"), "-p", into], { encoding: "utf8" });
  if (checked.status !== 0) throw new Error(`a response does not match its type:\n${checked.stdout}${checked.stderr}`);
}

const EVENTS: Record<string, string> = { status: "StatusEvent", run: "RunEvent", finished: "RunEvent", frames: "FramesEvent", complete: "CompleteEvent" };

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
