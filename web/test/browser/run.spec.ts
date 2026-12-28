import type { Page } from "@playwright/test";
import { FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT, runId } from "../fake/data.ts";
import { UGLY } from "../fake/ugly.ts";
import { expect, test } from "./base.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const row = (page: Page, name: string | RegExp) => page.getByRole("treegrid").getByRole("row", { name });
const REASON = /a retried delivery must not start a second run/;

test("a failed run says why, where and since when, and leads to the line", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(heading(page)).toHaveText("Retry deliveries without starting a second run");
  await expect(page).toHaveTitle(/^Failed: Retry deliveries/);
  const why = page.getByRole("region", { name: "Why it failed" });
  await expect(why.getByText("unit tests in test, exit code 101")).toBeVisible();
  await expect(why.getByRole("heading", { name: REASON })).toBeVisible();
  await expect(why.getByText("delivery.rs:214")).toBeVisible();
  await expect(why.getByRole("region", { name: "Source around the failure" }).locator("[aria-current]")).toContainText("assert_eq!(store.runs_for");
  // The band is about the failure alone; what is known around it stands below.
  await expect(why.getByRole("button")).toHaveText(["Copy", "Copy for an agent"]);
  await expect(page.getByText("On 9 of 80 commits")).toBeVisible();
  await expect(page.getByRole("link", { name: "passed", exact: true })).toHaveCount(2);
  await expect(page.getByText("Failed in 1 of 4 jobs, 1 skipped")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Breadcrumb" }).getByRole("link", { name: "acme/app" })).toHaveAttribute("href", /^\/runs\?repository=acme/);
  await expect(why.getByRole("link", { name: "Open log at line 30" })).toHaveAttribute("href", `/runs/${FAILED}/logs/${FAILED_ATTEMPT}?seq=25`);
  // The job that failed is open, with its steps.
  await expect(row(page, "unit tests")).toBeVisible();
  await expect(page.getByText("34 s longer than usual: build waited 27 s for a worker")).toBeVisible();
});

test("a failure can be handed on", async ({ page, context, fake }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto(`/runs/${FAILED}`);
  await page.getByRole("button", { name: "Copy", exact: true }).click();
  await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText().then((text) => text.replaceAll("\r\n", "\n")))).toMatch(/^crates\/intake\/src\/delivery\.rs:214\nassertion .*\nleft: 2\nright: 1$/);
  await fake("break", { match: "/evidence", status: 503, times: 1 });
  await page.getByRole("button", { name: "Copy for an agent" }).click();
  await expect(page.getByText("Nothing was copied.")).toBeVisible();
});

test("the failed jobs run again together, and the run comes back to life", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}`);
  await page.getByRole("button", { name: "Run failed jobs again" }).click();
  await expect(page.getByText("test runs again.")).toBeVisible();
  // The reason belonged to the attempt that was replaced.
  await expect(page.getByRole("region", { name: "Why it failed" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Cancel run" })).toBeVisible();
  await expect(row(page, /deploy-to-staging-environment/)).toContainText("Waits for test");

  await fake("settle", { run: FAILED, jobs: { test: "passed", "deploy-to-staging-environment": "passed" }, state: "passed" });
  await expect(page).toHaveTitle(/^Passed: Retry/);
  await expect(page.getByRole("button", { name: "Run failed jobs again" })).toHaveCount(0);
});

test("one job runs again by itself", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  await row(page, /^Failed test/).hover();
  await page.getByRole("button", { name: "Run test again" }).click();
  await expect(page.getByRole("button", { name: "Cancel test" })).toBeAttached();
});

test("R asks first on a branch, because what runs there may deploy", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.exitCode}`);
  const dialog = page.getByRole("alertdialog", { name: "Run the failed jobs again?" });
  await expect(async () => {
    await page.keyboard.press("r");
    await expect(dialog).toBeVisible({ timeout: 500 });
  }).toPass();
  await dialog.getByRole("button", { name: "Run failed jobs again" }).click();
  await expect(page.getByText("apply runs again.")).toBeVisible();
});

test("E opens the error in the log", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(async () => {
    await page.keyboard.press("e");
    await expect(page).toHaveURL(new RegExp(`/logs/${FAILED_ATTEMPT}`), { timeout: 1500 });
  }).toPass();
});

test("equal failures of a matrix are one, and lead to each log", async ({ page, fake }) => {
  await fake("ugly", { workers: 4 });
  await page.goto(`/runs/${UGLY.matrix}`);
  const why = page.getByRole("region", { name: "Why it failed" });
  await expect(why.getByText("unit tests in 3 of 32 test jobs")).toBeVisible();
  await expect(why.getByRole("list", { name: "Where it failed" }).getByRole("link")).toHaveCount(3);
  await expect(why.getByRole("heading", { name: REASON })).toHaveCount(1);
  const grid = page.getByRole("treegrid");
  await expect(grid.getByRole("row", { name: /32 jobs, 3 failed/ })).toHaveAttribute("aria-expanded", "true");
  await expect(grid.getByRole("row", { level: 2 })).toHaveCount(9);
  await page.getByText("Show 8 more").click();
  await expect(grid.getByRole("row", { level: 2 })).toHaveCount(17);
  await page.getByRole("button", { name: "Failed 3" }).click();
  await expect(grid.getByRole("row")).toHaveCount(5);
});

test("of several failures one is open, and any other can be", async ({ page, fake }) => {
  await fake("ugly", { workers: 4 });
  await page.goto(`/runs/${UGLY.manyFailures}`);
  const why = page.getByRole("region", { name: "Why it failed" });
  const failures = page.getByRole("region", { name: "11 different failures" });
  await failures.getByRole("button", { name: /e2e-login/ }).click();
  await expect(why.getByText("playwright in e2e-login, exit code 1")).toBeVisible();
  await expect(why.getByText("checkout › step 3")).toBeVisible();
  await expect(why.getByRole("region", { name: "Output around the failure" })).toContainText("test result: FAILED");
  await expect(why.getByText("This job had no network.")).toHaveCount(0);
  await failures.getByRole("button", { name: /e2e-payment/ }).click();
  await expect(why.getByText("let it run on a worker that allows it: runs_on: { labels: [egress] }")).toBeVisible();
  await failures.getByRole("button", { name: "3 more failed jobs" }).click();
  await expect(page.getByRole("button", { name: "Failed 11" })).toHaveAttribute("aria-pressed", "true");
});

test("a failure that nobody recognised is named by its line of the log", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.exitCode}`);
  await expect(page.getByRole("heading", { name: "operation error S3: PutBucketVersioning, https response error StatusCode: 403", exact: true })).toBeVisible();
  await expect(page.getByText("Found in the log. No test or compiler format was recognized.")).toBeVisible();
  await expect(page.getByText("Log of apply, its last lines")).toBeVisible();
  await expect(page.getByRole("region", { name: "Output around the failure" }).locator("[aria-current]")).toContainText("error: operation error S3");
  await page.goto(`/runs/${UGLY.timedOut}`);
  await expect(page.getByRole("heading", { name: /Stopped after its limit of 10 min/ })).toBeVisible();
  await page.goto(`/runs/${UGLY.workerLost}`);
  await expect(page.getByRole("heading", { name: "The worker failed, not your change." })).toBeVisible();
  await expect(page.getByRole("region", { name: "Why it failed" })).toHaveCount(0);
});

test("a reason that is still being read is asked for until it is there", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.unread}`);
  await expect(page.getByRole("heading", { name: "Reading why it failed" })).toBeVisible();
  await expect.poll(async () => (await fake("seen")).filter((each: string) => each.endsWith(`${UGLY.unread}/wait`)).length).toBeGreaterThan(2);
});

test("the timeline is walked with the keys", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  const lint = row(page, /^Passed lint/);
  await expect(async () => {
    await lint.focus();
    await page.keyboard.press("ArrowRight");
    await expect(lint).toHaveAttribute("aria-expanded", "true", { timeout: 300 });
  }).toPass();
  await expect(row(page, "clippy")).toBeVisible();
  await page.keyboard.press("ArrowLeft");
  await expect(lint).toHaveAttribute("aria-expanded", "false");
  await page.keyboard.press("ArrowDown");
  await expect(row(page, /^Failed test/)).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/logs/${FAILED_ATTEMPT}\\?seq=25`));
});

/** How far things have moved since the page began. */
const shifted = (page: Page) =>
  page.evaluate(
    () =>
      new Promise<number>((resolve) => {
        let total = 0;
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries() as (PerformanceEntry & { value: number })[]) total += entry.value;
        }).observe({ type: "layout-shift", buffered: true });
        setTimeout(() => resolve(total), 100);
      }),
  );

test("what is slow to come has its place, and nothing moves", async ({ page, fake }) => {
  for (const width of [390, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const match of ["/source", "/pipeline", "/flakes"]) {
      await fake("reset");
      await fake("slow", { match, ms: 900 });
      await page.goto(`/runs/${FAILED}`);
      await expect(page.getByText("On 9 of 80 commits")).toBeVisible();
      await expect(page.getByText("assert_eq!(store.runs_for")).toBeVisible();
      await page.waitForTimeout(200);
      expect(await shifted(page), `${match} at ${width}`).toBeLessThan(0.02);
    }
    await fake("reset");
    await fake("ugly", { workers: 1 });
    await fake("slow", { match: "/log", ms: 900 });
    await page.goto(`/runs/${UGLY.timedOut}`);
    await expect(page.getByText("waits for the bank's page")).toBeVisible();
    await page.waitForTimeout(200);
    expect(await shifted(page), `the last lines at ${width}`).toBeLessThan(0.02);
  }
});

test("artifacts appear when the job that stored them settles", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByText("None yet.")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { test: "passed" }, artifacts: true });
  await expect(page.getByRole("button", { name: /^test-report/ })).toBeVisible();
});

test("a job says which jobs it waits for", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByText("Waits for test and build")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText("Waits for build")).toBeVisible();
});

test("a live run is watched without anything moving", async ({ page, fake }) => {
  for (const width of [390, 1440]) {
    await fake("reset");
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`/runs/${LIVE}`);
    const now = page.getByRole("region", { name: "Now" });
    await expect(now.getByText("case_030")).toBeVisible();
    await expect(now.getByText("unit tests")).toBeVisible();
    await expect(now.getByRole("link", { name: "test" })).toHaveAttribute("href", `/runs/${LIVE}/logs/${LIVE_ATTEMPT}`);
    for (let i = 0; i < 5; i++) await fake("log", { attempt: LIVE_ATTEMPT, lines: [`line ${i} ${"and on ".repeat(i * 20)}`] });
    await expect(now.getByText("line 4")).toBeVisible();
    await fake("settle", { run: LIVE, jobs: { test: "passed" } });
    await expect(page.getByText("Waits for build")).toBeVisible();
    // What is over stays where it was read.
    await expect(now.getByText("line 4")).toBeVisible();
    await fake("settle", { run: LIVE, jobs: { build: "passed", "deploy-to-staging-environment": "passed" }, state: "passed" });
    await expect(page).toHaveTitle(/^Passed: /);
    await expect(now.getByText("line 4")).toBeVisible();
    await page.waitForTimeout(300);
    expect(await shifted(page), `at ${width}`).toBeLessThan(0.02);
  }
});

test("a live run in which nothing happens asks for nothing", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("region", { name: "Now" }).getByText("case_030")).toBeVisible();
  await page.waitForTimeout(1500);
  const before = (await fake("seen")).length;
  await page.waitForTimeout(4000);
  expect((await fake("seen")).length).toBe(before);
});

test("an artifact's files can be found, read and downloaded", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  const dialog = page.getByRole("dialog", { name: "test-report" });
  await expect(async () => {
    await page.getByRole("button", { name: /^test-report/ }).click({ timeout: 500 });
    await expect(dialog).toBeVisible({ timeout: 1000 });
  }).toPass();
  await dialog.getByLabel("Find a file").fill("JUNIT");
  await expect(dialog.getByText("2 of 4 files")).toBeVisible();
  await dialog.getByRole("button", { name: "store.xml, view junit/store.xml" }).click();
  await expect(dialog.getByRole("region", { name: "Contents of junit/store.xml" })).toContainText("contents of junit/store.xml");
  await expect(dialog.getByRole("link", { name: "Download junit/store.xml" })).toHaveAttribute("href", /^\/api\/v1\/tenants\/acme\/objects\//);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Not kept: quota exceeded")).toBeVisible();
});

test("canceling asks first, reports a refusal in place and gives focus back", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  const cancel = page.getByRole("button", { name: "Cancel test" });
  const dialog = page.getByRole("alertdialog", { name: "Cancel test?" });
  // The first press may come before the page listens.
  await expect(async () => {
    await cancel.click({ timeout: 500 });
    await expect(dialog).toBeVisible({ timeout: 500 });
  }).toPass();
  await fake("break", { match: "/cancel", status: 403, body: { code: "forbidden", message: "not permitted" } });
  await dialog.getByRole("button", { name: "Cancel job" }).click();
  await expect(dialog.getByRole("alert")).toHaveText("You may not do this: not permitted.");
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(cancel).toBeFocused();

  await page.getByRole("button", { name: "Cancel run" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Cancel run" }).click();
  await expect(page.getByRole("button", { name: "Canceling…" })).toBeDisabled();
});

test("an outage is said and mends itself", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  await fake("break", { match: "/events", status: 503, times: 3 });
  await fake("cut");
  await expect(page.getByText(/^Not live since/)).toBeVisible();
  // What happens meanwhile is not lost.
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText(/^Not live since/)).toHaveCount(0, { timeout: 15_000 });
  await expect(page.getByText("Waits for build")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { build: "passed", "deploy-to-staging-environment": "passed" }, state: "passed" });
  await expect(page).toHaveTitle(/^Passed: /);
});

test("a controller that restarts is followed again without a word", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  const opened = async () => (await fake("seen")).filter((each: string) => /\/runs\/.*\/events/.test(each)).length;
  await expect.poll(opened).toBe(1);
  await fake("stop");
  await expect.poll(opened).toBe(2);
  await expect(page.getByText(/^Not live since/)).toHaveCount(0);
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText("Waits for build")).toBeVisible();
});

test("access that is taken away ends the updates for good", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  const opened = async () => (await fake("seen")).filter((each: string) => /\/runs\/.*\/events/.test(each)).length;
  await expect.poll(opened).toBe(1);
  await fake("revoke");
  await expect(page.getByText("Updates have stopped")).toBeVisible();
  await page.waitForTimeout(1500);
  expect(await opened()).toBe(1);
});

test("a run in every state can be opened, and says where it came from", async ({ page }) => {
  for (const [n, said] of [
    [4, "Queued for"],
    [5, "Infrastructure failed"],
    [6, "Passed"],
    [7, "Canceled"],
    [8, "Timed out"],
    [10, "Skipped, none of its jobs had to run"],
  ] as const) {
    await page.goto(`/runs/${runId(n)}`);
    await expect(page.getByRole("banner").or(page.locator("header")).getByText(said).last()).toBeVisible();
  }
  await expect(page.getByRole("navigation", { name: "Breadcrumb" })).toContainText("acme/storefront-web#41");
  await expect(heading(page)).toHaveText("Describe the release process");
  await expect(page.getByRole("complementary", { name: "About this run" }).getByText("mina-h")).toBeVisible();
});

test("an ended session stops the updates and says so", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  await fake("session", { signedIn: false });
  await expect(page.getByText("your session has ended")).toBeVisible();
});

test("details that could not be read are a failure, not an empty run", async ({ page, fake }) => {
  await fake("break", { match: "/artifacts", times: 1 });
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByText("Could not read the artifacts.")).toBeVisible();
  await expect(page.getByText("This run stored none.")).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("button", { name: /^test-report/ })).toBeVisible();
});

test("a run that is not there, or not for this reader, is a 404", async ({ page }) => {
  for (const address of [`/runs/${runId(999)}`, "/runs/nonsense"]) {
    expect((await page.goto(address))!.status()).toBe(404);
    await expect(page.getByRole("heading", { name: "There is no such page, or you may not see it" })).toBeVisible();
  }
});

test("a finished run asks for nothing more", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  // The sidebar asks once for itself when the page has begun.
  await page.waitForTimeout(500);
  const before = (await fake("seen")).filter((each: string) => each.includes("/runs/run_") || each.includes("/attempts/")).length;
  await page.waitForTimeout(2500);
  expect((await fake("seen")).filter((each: string) => each.includes("/runs/run_") || each.includes("/attempts/")).length).toBe(before);
});
