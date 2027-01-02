/**
 * The interface against a real controller, which the fake cannot vouch for: `node test/real.ts <config.json>`, run by
 * `crates/sentinel-api/tests/web_browser.rs` with the fixture's ids. It checks two things: that every response the
 * interface reads has the shape `src/api` says, and that what needs this
 * fixture works: a log that is still written, one with a gap, a very large one, and changes the controller may refuse.
 * `deployment.ts` has the rest, with real jobs.
 */
import { readFile } from "node:fs/promises";
import { chromium, expect } from "@playwright/test";
import { confirmed } from "./browser/final.ts";
import { type Answer, events, json, judge } from "./contract.ts";
import { totp } from "./totp.ts";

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

/** The type of each stream event's data. */
const EVENTS: Record<string, string> = { status: "StatusEvent", run: "RunEvent", finished: "RunEvent", frames: "FramesEvent", complete: "CompleteEvent" };

const browser = await chromium.launch();
const context = await browser.newContext({ baseURL: origin });
const page = await context.newPage();
const errors: string[] = [];
page.on("pageerror", (error) => errors.push(error.message));
page.on("console", (message) => message.type() === "error" && errors.push(`${page.url()}: ${message.text()}`));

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
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  });
  await step("every response has the shape its type says", contract);
  await step("the run page has the failure and both live and finished jobs", async () => {
    await page.reload();
    await expect(page.getByRole("navigation", { name: "Jobs of this run" }).getByText("beta").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Cancel run" })).toBeVisible();
  });
  await step("the list holds both repositories", async () => {
    await page.goto("/runs");
    for (const name of ["app", "web"]) await expect(page.locator("#main").getByRole("listitem").filter({ hasText: `${name} · #` }).first()).toBeVisible();
  });
  await step("a live log is followed", async () => {
    await page.goto(`/runs/${run}?attempt=${config.live_attempt}`);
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
    await page.goto(`/runs/${run}?attempt=${config.failed_attempt}&seq=1`);
    await expect(page.getByText("Some of it was lost; the log marks where.")).toBeAttached();
  });
  await step("one line in a large log is a step away", async () => {
    await page.goto(`/runs/${config.bulk}?attempt=${config.bulk_attempt}`);
    await page.getByRole("searchbox").fill("needle-7f3a");
    await expect(page.locator(".log-row", { hasText: "needle-7f3a" })).toBeInViewport({ timeout: 60_000 });
  });
  await step("a job runs again", async () => {
    await page.goto(`/runs/${run}/summary`);
    await page.getByRole("button", { name: "Run beta again" }).click();
    await expect(page.getByText("beta runs again.")).toBeVisible();
  });
  await step("a change right after signing in with the password asks for no other proof", async () => {
    await page.goto("/platform/registration");
    await page.getByRole("radio", { name: "Nobody new" }).check();
    await page.getByRole("button", { name: "Save policy" }).click();
    await expect(page.getByText("The policy is saved.")).toBeVisible();
  });
  await step("a secret is set, given to a job and deleted", async () => {
    await page.goto("/organizations/acme/secrets?repo=app");
    await page.getByRole("button", { name: "Add a secret" }).first().click();
    const dialog = page.getByRole("dialog", { name: "Add a secret to app" });
    await dialog.getByLabel("Name", { exact: true }).fill("WEB_TEST");
    await dialog.getByLabel("Value", { exact: true }).fill("not a real secret");
    await dialog.getByLabel("Job", { exact: true }).selectOption("Another job…");
    await dialog.getByLabel("Another job", { exact: true }).fill("beta");
    await dialog.getByRole("button", { name: "Add secret" }).click();
    await expect(page.getByRole("row", { name: /WEB_TEST/ })).toContainText("beta");
    await page.getByRole("button", { name: "More about WEB_TEST" }).click();
    await page.getByRole("menuitem", { name: "Delete" }).click();
    await confirmed(page, "WEB_TEST", "Delete secret", config.password);
    await expect(page.getByRole("button", { name: "More about WEB_TEST" })).toHaveCount(0);
  });
  await step("a repository's limits are set and taken back, and a shorter time is called off", async () => {
    const saved = async (fill: () => Promise<void>) => {
      await page.goto("/organizations/acme/storage");
      await page.getByRole("link", { name: "Limits of app" }).click();
      // The page before it has the organization's form, with the same fields.
      await expect(page.getByRole("heading", { name: "Limits of app" })).toBeVisible();
      await fill();
      await page.getByRole("button", { name: "Save limits" }).click();
    };
    const choice = page.locator("[name=choice]");
    await saved(async () => {
      await choice.selectOption("own");
      await page.getByLabel("Quota in GiB").fill("5");
    });
    await expect(page.getByText("The limits of app are saved.").first()).toBeVisible();
    await saved(async () => void (await choice.selectOption("inherit")));
    await expect(page.getByText("The limits of app are saved.").first()).toBeVisible();
    await saved(() => page.getByLabel("Keep logs", { exact: true }).fill("0.5"));
    await confirmed(page, "app", "Keep less", config.password);
    const waits = page.getByRole("list", { name: "Shorter times of app" });
    await waits.getByRole("button", { name: "Call off" }).click();
    await expect(waits).toHaveCount(0);
  });
  await step("a password change is refused for what it is, and a new address waits for its link", async () => {
    await page.goto("/account");
    await expect(page.getByRole("table", { name: "Browsers" }).getByRole("row", { name: /this one/ })).toContainText("Chrome on Linux");
    const password = page.getByRole("region", { name: "Password" });
    await password.getByRole("button", { name: "Change password" }).click();
    await password.getByLabel("Current password").fill("not the password");
    await password.getByLabel("New password").fill("twelve unrelated otters");
    await password.getByRole("button", { name: "Change password" }).click();
    await expect(password.getByText("That is not your current password.")).toBeVisible();
    const email = page.getByRole("region", { name: "Email address" });
    await email.getByRole("button", { name: "Add an address" }).click();
    await email.getByRole("textbox").fill("root@example.com");
    await email.getByRole("button", { name: "Send the link" }).click();
    await expect(email.getByText("root@example.com").first()).toBeVisible();
    await expect(email.getByText("not confirmed")).toBeVisible();
  });
  await step("an authenticator app is set up, and a cold change asks for it", async () => {
    const section = page.getByRole("region", { name: "Authenticator app" });
    await section.getByRole("button", { name: "Set up an app" }).click();
    await section.getByLabel("Your password").fill(config.password);
    await section.getByRole("button", { name: "Set up an app" }).click();
    const key = (await section.getByText(/^([A-Z2-7]{4} )+[A-Z2-7]{1,4}$/).textContent())!.replaceAll(" ", "");
    await section.getByLabel("Code from the app").fill(totp(key));
    await section.getByRole("button", { name: "Turn it on" }).click();
    const codes = page.getByRole("region", { name: "Store your recovery codes" });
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
    await page.getByRole("button", { name: "Use a recovery code" }).click();
    await page.getByLabel("Recovery code").fill(recovery);
    await page.getByRole("button", { name: "Confirm", exact: true }).click();
    const fresh = page.getByRole("region", { name: "Store your recovery codes" });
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
    await page.goto("/setup");
    await expect(page.getByRole("heading", { name: "Sentinel is set up" })).toBeVisible();
    await page.goto("/");
  });
  await step("a machine's command is given out, followed and withdrawn", async () => {
    await page.goto("/workers/add");
    await page.getByLabel("Name").fill("build-9");
    await page.getByRole("group", { name: "May jobs on this machine use the network?" }).getByRole("radio", { name: /^No/ }).check();
    const [answer] = await Promise.all([
      page.waitForResponse((response) => response.request().method() === "POST" && response.url().endsWith("/admin/worker-enrollments")),
      page.getByRole("button", { name: "Create command" }).click(),
    ]);
    expect(answer.status()).toBe(201);
    const issued = (await answer.json()) as { id: string };
    await expect(page.getByRole("region", { name: "Command that adds the worker" })).toContainText("--name build-9");
    await expect(page.getByText("Waiting for the machine.")).toBeVisible();
    await judge([
      ["administration", "IssuedEnrollment", issued],
      ["administration", "EnrollmentDetail", await json(context, `/api/v1/admin/worker-enrollments/${issued.id}`)],
      ["administration", "Enrollments", await json(context, "/api/v1/admin/worker-enrollments")],
    ]);
    await page.getByRole("button", { name: "Withdraw" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("The command was withdrawn");
  });
  await step("signing out ends the session", async () => {
    await page.getByRole("button", { name: /account menu$/ }).click();
    await page.getByRole("menuitem", { name: "Sign out" }).click();
    await expect(page.getByText("You are signed out.")).toBeVisible();
    await page.goto("/");
    await expect(page).toHaveURL(/\/login/);
  });
  expect(errors.filter((message) => !message.includes(": Failed to load resource"))).toEqual([]);
} catch (error) {
  console.error(`The page was ${page.url()} and said:\n${(await page.locator("body").innerText().catch(() => "")).slice(0, 3000)}`);
  if (errors.length) console.error("Errors of the pages:", errors);
  throw error;
} finally {
  await browser.close();
}

async function contract() {
  const artifacts = (await json(context, `/api/v1/runs/${run}/artifacts`)) as { artifacts: { id: string }[] };
  const reads: [type: string, path: string][] = [
    ["Me", "/me"],
    ["Tenants", "/tenants"],
    ["Health", "/health"],
    ["Security", "/me/security"],
    ["Sessions", "/me/sessions"],
    ["Grants", "/grants"],
    ["SetupStatus", "/setup"],
    ["GithubApp", "/github/app"],
    ["GithubApp", "/tenants/acme/github/app"],
    ["SignInWays", "/sign-in"],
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
    ["CleanupPreview", "/tenants/acme/storage/cleanups?kind=logs&older_than_days=1"],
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
    ["StorageUsers", "/admin/storage/usage"],
    ["StorageOfRepositories", "/admin/storage/usage?tenant=acme"],
    ["Backups", "/admin/backups"],
    ["Windows", "/admin/windows"],
    ["Updates", "/admin/updates"],
    ["PlatformAudit", "/admin/audit?limit=5"],
  ];
  const sources: [type: string, path: string][] = [
    ["Source", `${repo}/source`],
    ["Installations", "/tenants/acme/github/installations"],
    ["Deliveries", `${repo}/deliveries?limit=5`],
  ];
  const read = (module: string, list: [string, string][]) => Promise.all(list.map(async ([type, at]): Promise<Answer> => [module, type, await json(context, `/api/v1${at}`)]));
  const told = [
    ...(await events(context, origin, `/runs/${run}/events`, "run")),
    ...(await events(context, origin, `/runs/${config.bulk}/events`, "finished")),
    ...(await events(context, origin, `/attempts/${config.failed_attempt}/logs/stream`, "complete")),
  ];
  await judge([
    ...(await read("types", reads)),
    ...(await read("work", work)),
    ...(await read("administration", administration)),
    ...(await read("sources", sources)),
    ["aggregate", "RunOpening", await json(context, `/aggregate/run/${run}`)],
    ["aggregate", "RunDetails", await json(context, `/aggregate/run/${run}/summary`)],
    ...told.map(([name, data]): Answer => ["types", EVENTS[name]!, JSON.parse(data)]),
  ]);
}
