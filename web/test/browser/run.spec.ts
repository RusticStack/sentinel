import type { Locator, Page } from "@playwright/test";
import { LOG_WRAP_COOKIE } from "../../src/components/shell/cookies.ts";
import { EARLIER_ATTEMPT, FAILED, FAILED_ATTEMPT, jobId, LIVE, LIVE_ATTEMPT, PASSED, runId } from "../fake/data.ts";
import { UGLY } from "../fake/ugly.ts";
import { audit } from "./audit.ts";
import { expect, follows, listening, shiftOf, test } from "./base.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const row = (page: Page, name: string | RegExp) => page.getByRole("treegrid").getByRole("row", { name });
const log = (page: Page) => page.getByRole("region", { name: /^Log of/ });
const jobs = (page: Page) => page.getByRole("navigation", { name: "Jobs of this run" });
/** What a phone says of itself, for which the server wraps lines from the start, is not in the width. */
async function sized(page: Page, width: number) {
  await page.setViewportSize({ width, height: 900 });
  await page.context().addCookies([{ name: LOG_WRAP_COOKIE, value: width < 768 ? "1" : "0", url: "http://127.0.0.1" }]);
}
/** One press, which does its work also when it comes before the page's script. */
async function opens(press: Locator, shown: Locator) {
  await press.click();
  await expect(shown).toBeVisible();
}
/** On a phone the log is a screen of its own, below what is said about the job. */
const toLog = (page: Page) => log(page).evaluate((port) => port.scrollIntoView({ block: "end" }));
const still = async (page: Page, when: string) => {
  const { total, moved } = await shiftOf(page);
  expect(total, `${when}: ${moved}`).toBeLessThan(0.02);
};
const summary = (run: string) => `/runs/${run}/summary`;
/** The job `test`, as the fake numbers it. */
const TEST = `/runs/${FAILED}/jobs/${jobId(22)}`;
const REASON = /a retried delivery must not start a second run/;

test("a failed run opens at its error: the job, the step and the line", async ({ page }) => {
  // Before a script has run: all of it is in the first answer.
  await page.route("**/*.js", (route) => route.abort());
  await page.goto(`/runs/${FAILED}`);
  await expect(heading(page)).toHaveText("Retry deliveries without starting a second run");
  await expect(page).toHaveTitle(/^Failed: Retry deliveries/);
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
  await expect(page.getByText("Failed in 1 of 4 jobs, 1 skipped")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Breadcrumb" }).getByRole("link", { name: "acme/app" })).toHaveAttribute("href", "/repositories/repo_app");
  await expect(jobs(page).getByRole("link")).toHaveText([/^Summary/, /^test/, /^lint/, /^build/, /^deploy-to-staging-environment/]);
  await expect(jobs(page).getByRole("link", { name: /test/ })).toHaveAttribute("aria-current", "page");
  const why = page.getByRole("region", { name: "Why it failed" });
  await expect(why.getByText("unit tests failed, exit code 101")).toBeVisible();
  await expect(why.getByRole("heading", { name: REASON })).toBeVisible();
  await expect(why.getByText("crates/intake/src/delivery.rs:214")).toBeVisible();
  await expect(why.getByRole("button")).toHaveText(["Copy", "Copy for an agent"]);
  await expect(log(page).getByText(REASON)).toBeInViewport();
  await expect(log(page).getByRole("button", { name: /unit tests/, expanded: true })).toHaveAttribute("aria-expanded", "true");
});

test("the commit, the branch and the pull request lead to where the source is", async ({ page }) => {
  await page.goto(summary(FAILED));
  const change = page.getByRole("complementary", { name: "About this run" }).getByRole("region", { name: "Change" });
  await expect(change.getByRole("link")).toHaveCount(2);
  await expect(change.getByRole("link").first()).toHaveAttribute("href", /^https:\/\/github\.com\/acme\/app\/(pull\/\d+|tree\/.+)$|\/commit\/[0-9a-f]{40}$/);
  await expect(page.getByRole("banner").or(page.locator("header")).getByRole("link", { name: /^[0-9a-f]{7}$/ })).toHaveAttribute("href", /^https:\/\/github\.com\/acme\/app\/commit\/[0-9a-f]{40}$/);
});

test("the summary holds what there is about the run as a whole", async ({ page }) => {
  await page.goto(summary(FAILED));
  const why = page.getByRole("region", { name: "Why it failed" });
  await expect(why.getByRole("link", { name: REASON })).toHaveAttribute("href", TEST);
  await expect(page.getByText("On 9 of 80 commits")).toBeVisible();
  await expect(page.getByRole("link", { name: "passed", exact: true })).toHaveCount(2);
  // The job that failed is open when its steps come with the page. When they come later, nothing opens under the reader.
  const failed = row(page, /^Failed test/);
  await expect(async () => {
    if ((await failed.getAttribute("aria-expanded")) !== "true") await failed.press("ArrowRight", { timeout: 1000 });
    await expect(row(page, "unit tests")).toBeVisible({ timeout: 1000 });
  }).toPass();
  await expect(page.getByText("34 s longer than usual: build waited 27 s for a worker")).toBeVisible();
  await expect(page.getByRole("complementary", { name: "About this run" })).toContainText("Artifacts");
  const written = page.getByRole("region", { name: "Written by the jobs" });
  await expect(written.getByRole("row", { name: "intake 140 1" })).toBeVisible();
  await expect(written.getByRole("link", { name: "Full report" })).toHaveAttribute("rel", /noopener/);
});

test("beside the jobs only the summary scrolls, and not the page around it", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.uneven}/summary`);
  const section = page.getByRole("region", { name: "Also on GitHub" });
  await section.scrollIntoViewIfNeeded();
  await expect(section).toBeInViewport();
  await expect(page.getByRole("heading", { level: 1 })).toBeInViewport({ ratio: 1 });
});

test("what a run opens at follows from its state", async ({ page, fake }) => {
  const open = async (run: string, name: string) => {
    await page.goto(`/runs/${run}`);
    await expect(jobs(page).locator("[aria-current]")).toHaveText(new RegExp(`^${name}`));
    await expect(page).toHaveURL(new RegExp(`/runs/${run}$`));
  };
  await open(LIVE, "test");
  await open(PASSED, "test");
  await fake("ugly", { workers: 1 });
  await open(UGLY.uneven, "Summary");
  // The head of the jobs stays when they scroll, and until then it covers none of them.
  const [head, first] = await Promise.all([0, 1].map((n) => page.getByRole("treegrid").getByRole("row").nth(n).boundingBox()));
  expect(first!.y).toBeGreaterThanOrEqual(head!.y + head!.height - 1);
  await open(UGLY.exitCode, "apply");
  await open(UGLY.matrix, "shard 5/32");
  // What is open stays open while the run goes on.
  await open(LIVE, "test");
  await fake("settle", { run: LIVE, jobs: { build: "failed" } });
  await expect(jobs(page).getByRole("link", { name: /^Failed build/ })).toBeVisible();
  await expect(log(page)).toHaveAccessibleName("Log of test");
});

test("another job opens in place, and the browser goes back to the one before", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(log(page).getByText(REASON)).toBeInViewport();
  const documents: string[] = [];
  page.on("request", (request) => (request.isNavigationRequest() || request.url().includes("_rsc")) && documents.push(request.url()));
  // Before that, a link opens its page by itself.
  await listening(page, 'nav[aria-label="Jobs of this run"] a');
  await jobs(page).getByRole("link", { name: /build/ }).click();
  await expect(log(page)).toHaveAccessibleName("Log of build");
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}/jobs/${jobId(23)}$`));
  await expect(page.getByRole("region", { name: "Why it failed" })).toHaveCount(0);
  await jobs(page).getByRole("link", { name: /deploy/ }).click();
  await expect(page.getByText("Skipped, needed test")).toBeVisible();
  await jobs(page).getByRole("link", { name: "Summary" }).click();
  await expect(page.getByRole("treegrid")).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${summary(FAILED)}$`));
  for (const _ of [1, 2, 3]) await page.goBack();
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
  await expect(log(page).getByText(REASON)).toBeInViewport();
  expect(documents).toEqual([]);

  await fake("break", { match: "/logs", times: 9 });
  await jobs(page).getByRole("link", { name: /lint/ }).click();
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  await fake("calm");
});

test("what others say of the commit on GitHub stands beside the run and changes nothing about it", async ({ page }) => {
  await page.goto(summary(FAILED));
  const others = page.getByRole("region", { name: "Also on GitHub" });
  await expect(others.getByRole("listitem")).toHaveText([/^review.*Neutral/, /^check \(windows-2025\).*Not finished$/, /^notarize \(macos-15\).*Not known$/, /Action required/, /^test \(macos-15\).*Passed5:12$/, /^test \(windows-2025\).*Failed/]);
  await expect(others.getByRole("link")).toHaveCount(5);
  await expect(others.getByRole("link").first()).toHaveAttribute("href", /^https:\/\/github\.com\//);
  await page.goto(summary(PASSED));
  await expect(page.getByRole("region", { name: "Timeline" })).toBeVisible();
  await expect(others).toHaveCount(0);
});

test("a job has an address, for a line and for an earlier attempt too", async ({ page }) => {
  await page.goto(TEST);
  await expect(log(page).getByText(REASON)).toBeInViewport();
  await page.goto("about:blank");
  await page.goto(`${TEST}#24-26`);
  await expect(page.getByRole("region", { name: "Selected lines" })).toContainText("24 to 26, 3 lines");
  await page.goto(`${TEST}?attempt=${EARLIER_ATTEMPT}`);
  await expect(page.getByRole("button", { name: "Attempt 1" })).toBeVisible();
  await page.getByRole("link", { name: "See the newest" }).click();
  await expect(page.getByRole("region", { name: "Why it failed" })).toBeVisible();
  for (const nowhere of [`/runs/${FAILED}/jobs/${jobId(999)}`, `/runs/${FAILED}/jobs`, `/runs/${FAILED}/logs/x`, `${TEST}/more`]) expect((await page.goto(nowhere))!.status(), nowhere).toBe(404);
});

test("an earlier attempt is chosen in the job's head, with who asked for the next one and what the machines did", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByText("Run again by Dana Okafor")).toBeVisible();
  const menu = page.getByRole("menu", { name: "Attempts of this job" });
  await opens(page.getByRole("button", { name: "Attempt 2" }), menu);
  await expect(menu.getByRole("menuitemradio")).toHaveText([/^Attempt 2Run again by Dana Okafor/, /^Attempt 1/]);
  await expect(menu.getByRole("menuitemradio", { name: /Attempt 2/ })).toHaveAttribute("aria-checked", "true");
  await menu.getByRole("menuitemradio", { name: /Attempt 1/ }).click();
  await expect(page).toHaveURL(new RegExp(`${TEST}\\?attempt=${EARLIER_ATTEMPT}$`));
  await expect(page.getByRole("button", { name: "Attempt 1" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Why it failed" })).toHaveCount(0);
  await expect(log(page)).toBeVisible();

  // The machines lost it: what its worker said of it stands there, once it is known.
  await fake("lose", { run: FAILED, job: "test", attempts: [EARLIER_ATTEMPT], message: "the virtual machine around the job was killed from outside" });
  await page.reload();
  const why = page.getByRole("region", { name: "Why it ended" });
  await expect(why).toContainText("Attempt 1 ended by a fault.");
  await expect(why).toContainText("the virtual machine around the job was killed from outside");
  // Until then, and as nobody asked, it says what happened to them.
  await fake("lose", { run: FAILED, job: "test", attempts: [EARLIER_ATTEMPT], of: 30 });
  await page.reload();
  await expect(page.getByText("The worker was lost while the job ran.")).toBeVisible();
  await page.getByRole("link", { name: "See the newest" }).click();
  await expect(page.getByText("Ran again by itself after a fault")).toBeVisible();
  await opens(page.getByRole("button", { name: "Attempt 31" }), menu);
  await expect(menu.getByText("The newest 2 of 31 attempts")).toBeVisible();
});

test("a job that somebody runs again waits as a new attempt, and keeps those before", async ({ page }) => {
  await page.goto(TEST);
  await expect(page.getByRole("button", { name: "Attempt 2" })).toBeVisible();
  await opens(page.getByRole("button", { name: "Run failed jobs again" }), page.getByRole("button", { name: "Attempt 3" }));
  await expect(page.getByText("Waits for a worker")).toBeVisible();
  await expect(log(page)).toHaveCount(0);
  await page.goto(summary(FAILED));
  const earlier = page.getByRole("region", { name: "Earlier attempts" });
  await expect(earlier.getByRole("link")).toHaveText([/^test, attempt 2, run again by Dana Okafor/, /^test, attempt 1/]);
  await expect(earlier.getByRole("link").last()).toHaveAttribute("href", `${TEST}?attempt=${EARLIER_ATTEMPT}`);
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 390, height: 664 }, hasTouch: true, isMobile: true });

  test("the line of the error is on the first screen, also between the bars of a browser", async ({ page, context, fake }) => {
    await fake("ugly", { workers: 1 });
    for (const run of [FAILED, UGLY.matrix]) {
      await context.addCookies([{ name: LOG_WRAP_COOKIE, value: "1", url: "http://127.0.0.1" }]);
      await page.goto(`/runs/${run}`);
      const line = log(page).locator(".log-row.bg-fail-tint");
      await expect(line).toBeVisible();
      // Between the font's arrival and the next picture it is elsewhere, which nobody sees.
      await expect.poll(() => line.boundingBox().then((box) => box!.y + box!.height), run).toBeLessThanOrEqual(664);
      expect(await page.evaluate(() => scrollY)).toBe(0);
    }
  });
});

test("on a phone the jobs are a menu", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/runs/${FAILED}`);
  await expect(jobs(page)).toBeHidden();
  const build = page.getByRole("menuitem", { name: /build/ });
  await opens(page.getByRole("heading", { level: 2 }).getByRole("button"), build);
  await build.click();
  await expect(log(page)).toHaveAccessibleName("Log of build");
});

test("from the runs of a repository the error of a failed one is one press away", async ({ page }) => {
  await page.goto("/repositories/repo_app");
  await page.locator(`[data-run="${FAILED}"]`).getByRole("link", { name: /Retry deliveries/ }).click();
  await expect(log(page).getByText(REASON)).toBeInViewport();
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
  await jobs(page).getByRole("link", { name: /deploy/ }).click();
  await expect(page.getByText("Waits for test")).toBeVisible();

  await fake("settle", { run: FAILED, jobs: { test: "passed", "deploy-to-staging-environment": "passed" }, state: "passed" });
  await expect(page).toHaveTitle(/^Passed: Retry/);
  await expect(page.getByRole("button", { name: "Run failed jobs again" })).toHaveCount(0);
});

test("one job runs again by itself, from its page and from the timeline", async ({ page, fake }) => {
  // The only one that failed goes again with the button of the run, and a second one would say the same.
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByRole("button", { name: "Run failed jobs again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run job again" })).toHaveCount(0);
  await jobs(page).getByRole("link", { name: /lint/ }).click();
  await opens(page.getByRole("button", { name: "Run job again" }), page.getByText("lint runs again."));
  await fake("reset");
  await page.goto(summary(FAILED));
  await row(page, /^Failed test/).hover();
  await page.getByRole("button", { name: "Run test again" }).click();
  await expect(page.getByRole("button", { name: "Cancel test" })).toBeAttached();
});

test("R asks first on a branch, because what runs there may deploy", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.exitCode}`);
  const dialog = page.getByRole("alertdialog", { name: "Run the failed jobs again?" });
  await page.keyboard.press("r");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Run failed jobs again" }).click();
  await expect(page.getByText("apply runs again.")).toBeVisible();
});

test("what a step wrote is not drawn over the page around it", async ({ page }) => {
  await page.goto(summary(FAILED));
  const written = page.locator(".written").first();
  const above = page.locator("details", { has: written }).locator("summary");
  await written.scrollIntoViewIfNeeded();
  const before = await above.screenshot({ animations: "disabled" });
  // Thai marks stand on each other in any font that has them; those of Latin letters mostly fall into one place.
  await written.evaluate((box) => box.firstElementChild!.prepend("\u0e01" + "\u0e49\u0e34".repeat(60)));
  expect((await above.screenshot({ animations: "disabled" })).equals(before)).toBe(true);
});

test("E opens the error from the summary", async ({ page }) => {
  await page.goto(summary(FAILED));
  await page.keyboard.press("e");
  await expect(page).toHaveURL(new RegExp(`${TEST}$`));
});

test("equal failures of a matrix are one, and lead to each log", async ({ page, fake }) => {
  await fake("ugly", { workers: 4 });
  await page.goto(`/runs/${UGLY.matrix}`);
  const why = page.getByRole("region", { name: "Why it failed" });
  await expect(why.getByText("unit tests failed, exit code 101, and so in 3 of 32 test jobs")).toBeVisible();
  await expect(jobs(page).getByRole("button", { name: /test 3 of 32 failed/ })).toHaveAttribute("aria-expanded", "true");
  // What failed comes first, and long lists wait to be asked for.
  await expect(jobs(page).getByRole("listitem").getByRole("listitem")).toHaveCount(25);
  await why.getByRole("list", { name: "Where else it failed" }).getByRole("link").first().click();
  await expect(jobs(page).locator("[aria-current]")).toHaveText(/^shard 12\/32/);
  await expect(log(page).getByText(REASON)).toBeInViewport();

  await page.goto(summary(UGLY.matrix));
  await expect(why.getByRole("link")).toHaveCount(1);
  const grid = page.getByRole("treegrid");
  await expect(grid.getByRole("row", { name: /32 jobs, 3 failed/ })).toHaveAttribute("aria-expanded", "true");
  await expect(grid.getByRole("row", { level: 2 })).toHaveCount(9);
  await page.getByText("Show 8 more").click();
  await expect(grid.getByRole("row", { level: 2 })).toHaveCount(17);
  await page.getByRole("button", { name: "Failed 3" }).click();
  await expect(grid.getByRole("row")).toHaveCount(5);
});

test("different failures are listed once each and lead to their jobs", async ({ page, fake }) => {
  await fake("ugly", { workers: 4 });
  await page.goto(summary(UGLY.manyFailures));
  const failures = page.getByRole("region", { name: "11 different failures" });
  await expect(failures.getByRole("link")).toHaveCount(11);
  const why = page.getByRole("region", { name: "Why it failed" });
  await failures.getByRole("link", { name: /e2e-login/ }).click();
  await expect(why.getByText("playwright failed, exit code 1")).toBeVisible();
  await expect(why.getByText("checkout › step 3")).toBeVisible();
  await expect(why.getByText("This job had no network.")).toHaveCount(0);
  await jobs(page).getByRole("link", { name: /e2e-payment/ }).click();
  await expect(why.getByText("let it run on a worker that allows it: runs_on: { labels: [egress] }")).toBeVisible();
});

test("a failure that nobody recognised is named by its line of the log", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.exitCode}`);
  await expect(page.getByRole("heading", { name: "operation error S3: PutBucketVersioning, https response error StatusCode: 403", exact: true })).toBeVisible();
  await expect(page.getByText("Found in the log. No test or compiler format was recognized.")).toBeVisible();
  await expect(page.getByText("The service postgres ended before the job did.")).toBeVisible();
  await expect(log(page).getByText("error: operation error S3")).toBeInViewport();
  await page.goto(`/runs/${UGLY.timedOut}`);
  await expect(page.getByRole("heading", { name: /Stopped after its limit of 10 min/ })).toBeVisible();
  await page.goto(`/runs/${UGLY.workerLost}`);
  await expect(page.getByRole("heading", { name: "The worker failed, not your change." })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy", exact: true })).toHaveCount(0);
});

test("a job that could not begin says what is missing and who can add it", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await fake("trouble", { run: UGLY.workerLost, message: "secret DEPLOY_TOKEN: not set for this job" });
  await page.goto(`/runs/${UGLY.workerLost}`);
  await expect(page.getByRole("heading", { name: "The secret DEPLOY_TOKEN is not set for this job" })).toBeVisible();
  await expect(page.getByText("not your change")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open the secrets" })).toHaveAttribute("href", /\/organizations\/acme\/secrets\?repo=/);
});

test("a job without the approval its secret wants says so as its own failure", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await fake("trouble", { run: UGLY.workerLost, state: "failed", message: "secret DEPLOY_TOKEN: given only to a job that was approved, and this one has no `approval`" });
  await page.goto(`/runs/${UGLY.workerLost}`);
  await expect(page.getByRole("heading", { name: "This job does not get the secret DEPLOY_TOKEN" })).toBeVisible();
  await expect(page.getByText("this one has no approval")).toBeVisible();
  await expect(page.getByText("not your change")).toHaveCount(0);
});

const LONG_SERVICE = "a-database-with-a-name-as-long-as-one-may-be-for-the-integration-tests";

test("a service that ended early is named near the error, with its log", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await fake("services", { run: UGLY.exitCode, names: ["postgres", LONG_SERVICE], ended: [LONG_SERVICE] });
  await page.goto(`/runs/${UGLY.exitCode}`);
  await expect(page.getByText(`The service ${LONG_SERVICE} ended before the job did.`)).toBeVisible();
  // The log opens at the error, not at what the services wrote below it.
  await expect(page.locator(".log-text", { hasText: "Error: could not connect to the database" })).toBeInViewport();
  await page.getByRole("button", { name: "See its log" }).click();
  await expect(page.getByText(`--- service ${LONG_SERVICE}: ended with 137`, { exact: true })).toBeInViewport();
  // The one that lasted has its log too.
  await page.getByRole("button", { name: "Services" }).click();
  await page.getByRole("menuitem", { name: "postgres" }).click();
  await expect(page.getByText("--- service postgres: running", { exact: true })).toBeInViewport();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});

test("a service that ended early is said quietly of a job that passed", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await fake("services", { run: UGLY.uneven, names: ["postgres", "redis"], ended: ["redis"] });
  const { run } = (await (await page.request.get(`/api/v1/runs/${UGLY.uneven}/wait`)).json()) as { run: { jobs: { id: string }[] } };
  await page.goto(`/runs/${UGLY.uneven}/jobs/${run.jobs[0]!.id}`);
  await expect(page.getByText("The service redis ended before the job did.")).toBeVisible();
  await expect(page.getByRole("region", { name: "Why it failed" })).toHaveCount(0);
  await page.getByRole("button", { name: "See its log" }).click();
  await expect(page.getByText("--- service redis: ended with 137", { exact: true })).toBeInViewport();
});

test("a reason that is still being read is asked for until it is there", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.unread}`);
  await expect(page.getByRole("heading", { name: "Reading why it failed" })).toBeVisible();
  await expect.poll(async () => (await fake("seen")).filter((each: string) => each.endsWith(`${UGLY.unread}/wait`)).length).toBeGreaterThan(2);
});

test("the timeline is walked with the keys", async ({ page }) => {
  await page.goto(summary(FAILED));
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
  await expect(page).toHaveURL(new RegExp(`${TEST}$`));
});

for (const width of [390, 1024, 1440]) {
  test(`what is slow to come has its place at ${width}, and nothing moves`, async ({ page, fake }) => {
    await sized(page, width);
    for (const match of ["/pipeline", "/flakes", "/artifacts"]) {
      await fake("reset");
      await fake("slow", { match, ms: 900 });
      await page.goto(summary(FAILED));
      await expect(page.getByText("On 9 of 80 commits")).toBeVisible();
      await page.waitForTimeout(200);
      await still(page, `${match} at ${width}`);
    }
    for (const match of ["/pipeline", "/outline", "/logs"]) {
      await fake("reset");
      await fake("slow", { match, ms: 900 });
      await page.goto(`/runs/${FAILED}`);
      await toLog(page);
      await expect(log(page).getByText(REASON)).toBeInViewport();
      await page.waitForTimeout(200);
      await still(page, `${match} at ${width}`);
    }
  });
}

test("artifacts appear when the job that stored them settles", async ({ page, fake }) => {
  await page.goto(summary(LIVE));
  await expect(page.getByText("None yet.")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { test: "passed" }, artifacts: true });
  await expect(page.getByRole("button", { name: /^test-report/ })).toBeVisible();
});

test("a job says which jobs it waits for", async ({ page, fake }) => {
  await page.goto(summary(LIVE));
  await expect(page.getByText("Waits for test and build")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText("Waits for build")).toBeVisible();
});

test("a live run is watched without anything moving", async ({ page, fake }) => {
  for (const width of [390, 1440]) {
    await fake("reset");
    await sized(page, width);
    // Low enough for the lines to fill it: above that a new one moves the head of the next step, as it should.
    await page.setViewportSize({ width, height: 800 });
    await page.goto(`/runs/${LIVE}`);
    await toLog(page);
    await expect(log(page).getByText("case_030")).toBeInViewport();
    for (let i = 0; i < 5; i++) await fake("log", { attempt: LIVE_ATTEMPT, lines: [`line ${i} ${"and on ".repeat(i * 20)}`] });
    await expect(log(page).getByText("line 4")).toBeInViewport();
    await fake("settle", { run: LIVE, jobs: { test: "passed" } });
    await fake("settle", { run: LIVE, jobs: { build: "passed", "deploy-to-staging-environment": "passed" }, state: "passed" });
    await expect(page).toHaveTitle(/^Passed: /);
    // What is over stays where it was read.
    await expect(log(page).getByText("line 4")).toBeInViewport();
    await page.waitForTimeout(300);
    await still(page, `at ${width}`);
  }
});

test("a live run in which nothing happens asks for nothing", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(log(page).getByText("case_030")).toBeVisible();
  // Those of the work, of the run and of its log.
  await expect.poll(async () => (await fake("seen")).filter((each: string) => /\/(events|stream)$/.test(each)).length).toBe(3);
  await page.waitForTimeout(1500);
  const before = (await fake("seen")).length;
  await page.waitForTimeout(4000);
  expect((await fake("seen")).length).toBe(before);
});

test("an artifact's files can be found, read and downloaded", async ({ page }) => {
  await page.goto(summary(FAILED));
  const dialog = page.getByRole("dialog", { name: "test-report" });
  await opens(page.getByRole("button", { name: /^test-report/ }), dialog);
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
  await page.goto(summary(LIVE));
  const cancel = page.getByRole("button", { name: "Cancel test" });
  const dialog = page.getByRole("alertdialog", { name: "Cancel test?" });
  await opens(cancel, dialog);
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

test("an allowed failure opens at its error, and looks neither passed nor failed", async ({ page, fake }) => {
  await fake("settle", { run: FAILED, jobs: { test: "allowed_failure", "deploy-to-staging-environment": "passed" }, state: "allowed_failure" });
  await page.goto(`/runs/${FAILED}`);
  await expect(page).toHaveTitle(/^Failed, allowed: /);
  await expect(page.getByText("Failed, allowed in 1 of 4 jobs")).toBeVisible();
  await expect(page.locator(".bg-pass-tint")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Why it failed" })).toContainText("The pipeline allows it.");
  await expect(log(page).getByText(REASON)).toBeInViewport();
  // The run did not fail by it, so there is nothing that the controller would run again for the run as a whole.
  await expect(page.getByRole("button", { name: /Run failed jobs again/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run job again" })).toBeVisible();
  await page.goto("/runs");
  await expect(page.locator(`[data-run="${FAILED}"]`).getByRole("img", { name: "Failed, allowed" })).toBeVisible();
});

test("an allowed failure says how it ended", async ({ page, fake }) => {
  await fake("settle", { run: FAILED, jobs: { test: "allowed_failure", "deploy-to-staging-environment": "passed" }, state: "allowed_failure", how: "out_of_memory" });
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByRole("region", { name: "test", exact: true }).getByText("Out of memory, allowed").first()).toBeVisible();
  await expect(log(page).getByRole("button", { name: /unit tests/, expanded: true })).toContainText("Out of memory, allowed");
});

test("a job without the artifact it had to make names it and where it was looked for", async ({ page, fake }) => {
  await fake("ugly", { workers: 1 });
  await page.goto(`/runs/${UGLY.noArtifact}`);
  const why = page.getByRole("region", { name: "Why it failed" });
  await expect(why).toContainText("The job failed after its last step");
  await expect(why.getByRole("heading")).toHaveText("required artifact `installer` was not published: no file matches `dist/*.msi` or `dist/*.deb`");
  await page.goto("/runs");
  await expect(page.locator(`[data-run="${UGLY.noArtifact}"]`)).toContainText("package: required artifact `installer` was not published");
});

test("the number of a run is whole on a phone, beside what can be done", async ({ page }) => {
  await sized(page, 320);
  // Its repository has a long name.
  await page.goto(`/runs/${runId(4)}`);
  await expect(page.getByRole("button", { name: "Cancel run" })).toBeVisible();
  const number = page.getByRole("navigation", { name: "Breadcrumb" }).locator("[aria-current=page] > *");
  await expect(number).toHaveText(/^#\d+$/);
  expect(await number.evaluate((name) => name.scrollWidth - name.clientWidth)).toBe(0);
});

test("a job that waits names the workers that could take it", async ({ page }) => {
  await page.goto(`/runs/${runId(4)}`);
  await jobs(page).getByRole("link", { name: /lint/ }).click();
  await expect(page.getByText(/^Waits for a worker for/)).toBeVisible();
  await expect(page.getByRole("region", { name: "Workers for lint" })).toBeVisible();
});

test("a job that runs again by itself names the fault that ended its last attempt", async ({ page, fake }) => {
  const fault = page.getByRole("region", { name: "Its last fault" });
  await page.goto(`/runs/${runId(4)}`);
  await jobs(page).getByRole("link", { name: /lint/ }).click();
  await expect(page.getByText(/^Waits for a worker for/)).toBeVisible();
  await expect(fault).toHaveCount(0);
  await fake("lose", { run: runId(4), job: "lint", attempts: [EARLIER_ATTEMPT], message: "image pull: registry-1.docker.io sent nothing for 30 s" });
  await expect(fault).toContainText("Attempt 1 ended by a fault. The worker could not get the image from the registry.");
  await expect(fault).toContainText("registry-1.docker.io sent nothing for 30 s");
  await page.goto(summary(runId(4)));
  await expect(page.getByRole("region", { name: "Why lint waits" })).toContainText("The worker could not get the image from the registry.");

  // Also while it runs, and where the machine can no longer say what happened.
  await fake("lose", { run: LIVE, job: "test", attempts: [EARLIER_ATTEMPT] });
  await page.goto(`/runs/${LIVE}`);
  await expect(fault).toContainText("Attempt 1 ended by a fault. The worker was lost while the job ran.");
  await expect(log(page)).toBeVisible();
});

test("a run that waits says why before anybody opens a job", async ({ page, fake }) => {
  await fake("ugly");
  await page.goto(`/runs/${UGLY.waiting}`);
  const why = page.getByRole("region", { name: "Why image waits" });
  await expect(why).toContainText("no worker has the labels machine-room-2-with-the-signing-hardware or release");
  await expect(why.getByRole("region", { name: "Workers for image" })).toBeVisible();
});

test("one job of a run is canceled where its log is", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  const dialog = page.getByRole("alertdialog", { name: "Cancel test?" });
  await opens(page.getByRole("region", { name: "test", exact: true }).getByRole("button", { name: "Cancel job" }), dialog);
  await dialog.getByRole("button", { name: "Cancel job" }).click();
  await expect(page.getByText("Canceling. Work that has started is being stopped.")).toBeVisible();
  expect((await fake("seen")).filter((each: unknown) => JSON.stringify(each).includes("/cancel"))).toHaveLength(1);
  await expect(page.getByRole("button", { name: "Cancel run" })).toBeEnabled();
});

test("a log adds no links to the page, and a chosen line has one to copy", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto(TEST);
  await expect(log(page).getByText(REASON)).toBeInViewport();
  await expect(log(page).getByRole("link")).toHaveCount(0);
  const chosen = page.getByRole("region", { name: "Selected lines" });
  await opens(log(page).locator(".log-number").getByText("24", { exact: true }), chosen);
  await chosen.getByRole("button", { name: "Copy link" }).click();
  await expect(chosen.getByRole("button", { name: "Copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/\/jobs\/[^/]+\?attempt=[^#]+#24$/);
});

test("a cache that was too large to store says what comes of it", async ({ page, fake }) => {
  const caches = [{ name: "target", outcome: "miss", bytes: 0, publish: "too_slow" }, { name: "cargo", outcome: "hit", bytes: 5, publish: "sealed" }];
  await fake("caches", { attempt: FAILED_ATTEMPT, caches });
  await page.goto(summary(FAILED));
  const section = page.getByRole("region", { name: "Caches" });
  await expect(section.getByRole("listitem").filter({ hasText: "target" })).toContainText("Not stored: too large for the time there is. The next job starts without it. The worker tries again after 6 hours.");
  await expect(section.getByText("Not stored")).toHaveCount(1);
});

test("a cache that did not come out of its microVM says what kept it", async ({ page, fake }) => {
  const caches = [{ name: "gradle", outcome: "absent", bytes: 0, publish: "unreadable" }, { name: "cargo", outcome: "hit", bytes: 5, publish: "unchanged" }];
  await fake("caches", { attempt: FAILED_ATTEMPT, caches });
  await page.goto(summary(FAILED));
  const section = page.getByRole("region", { name: "Caches" });
  await expect(section.getByRole("listitem").filter({ hasText: "gradle" })).toContainText("Not stored: the microVM could not read all of it. The next job starts without it.");
  await expect(section.getByText("Not stored")).toHaveCount(1);
});

test("an outage is said and mends itself", async ({ page, fake }) => {
  await page.goto(summary(LIVE));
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
  await page.goto(summary(LIVE));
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
  await expect(page.getByRole("navigation", { name: "Breadcrumb" })).toContainText("acme/storefront-web#890");
  await expect(heading(page)).toHaveText("Describe the release process");
  await page.goto(summary(runId(10)));
  await expect(page.getByRole("complementary", { name: "About this run" }).getByText("mina-h")).toBeVisible();
});

test("an ended session stops the updates and says so", async ({ page, fake }) => {
  await page.goto(summary(LIVE));
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  await fake("session", { signedIn: false });
  await expect(page.getByText("your session has ended")).toBeVisible();
});

test("details that could not be read are a failure, not an empty run", async ({ page, fake }) => {
  await fake("break", { match: "/artifacts", times: 1 });
  await page.goto(summary(FAILED));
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
  await expect(log(page).getByText(REASON)).toBeVisible();
  // The sidebar asks once for itself when the page has begun.
  await follows(fake);
  await page.waitForTimeout(500);
  const before = (await fake("seen")).filter((each: string) => each.includes("/runs/run_") || each.includes("/attempts/")).length;
  await page.waitForTimeout(2500);
  expect((await fake("seen")).filter((each: string) => each.includes("/runs/run_") || each.includes("/attempts/")).length).toBe(before);
});

test("a job that asks is approved on the page of its run, and then goes on", async ({ page, fake }) => {
  await fake("approval", { rests: true });
  await page.goto(`/runs/${LIVE}`);
  const asks = page.getByRole("region", { name: "Waits for approval" });
  await expect(asks.getByRole("heading")).toHaveText("Deploy to production?");
  await expect(asks).toContainText("waits until an administrator of acme approves it. Asked 4 min ago.");
  await expect(page.locator("header").getByText("Waits for approval of deploy-to-staging-environment")).toBeVisible();
  await asks.getByRole("button", { name: "Approve deploy-to-staging-environment" }).click();
  await expect(page.getByText("deploy-to-staging-environment goes on.")).toBeVisible();
  await expect(asks).toHaveCount(0);
  await jobs(page).getByRole("link", { name: /deploy/ }).click();
  await expect(page.getByText(/^Deploy to production\? Approved by dana/)).toBeVisible();
});

test("a refusal needs a reason, and the run shows who refused and why", async ({ page, fake }) => {
  await fake("approval", { rests: true });
  await page.goto(`/runs/${LIVE}`);
  await page.getByRole("button", { name: "Refuse deploy-to-staging-environment" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Refuse deploy-to-staging-environment?" });
  await dialog.getByRole("button", { name: "Refuse" }).click();
  await expect(dialog.getByRole("alert")).toHaveText("Say why, for whoever reads the run.");
  await dialog.getByLabel("Why").fill("The release notes are missing");
  await dialog.getByRole("button", { name: "Refuse" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page).toHaveTitle(/^Canceled: /);
  await jobs(page).getByRole("link", { name: /deploy/ }).click();
  await expect(page.getByText(/Refused by dana .*: The release notes are missing$/)).toBeVisible();
});

test("who may not answer sees what the run waits for, and no buttons", async ({ page, fake }) => {
  await fake("approval", { may: false, not_author: true });
  await page.goto(`/runs/${LIVE}`);
  const asks = page.getByRole("region", { name: "Waits for approval" });
  await expect(asks).toContainText("other than who caused the run");
  await expect(asks.getByRole("button")).toHaveCount(0);
});

test("whoever answers sees the guarded secrets and the inputs of the run", async ({ page, fake }) => {
  await fake("approval", { secrets: [{ name: "DEPLOY_KEY", approval: "admins" }], inputs: [{ name: "target", value: "eu\\u{202e} <b>" }, { name: "note", value: "long_".repeat(200) }] });
  await sized(page, 390);
  await page.goto(`/runs/${LIVE}`);
  const asks = page.getByRole("region", { name: "Waits for approval" });
  await expect(asks).toContainText("Approved, it gets DEPLOY_KEY, which other jobs do not get.");
  await expect(asks).toContainText("target: eu\\u{202e} <b>");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  expect(await audit(page, "stakes")).toEqual([]);
});

test("a run that a machine caused says why nobody can approve it", async ({ page, fake }) => {
  await fake("approval", { may: false, not_author: true, author_unknown: true });
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("region", { name: "Waits for approval" })).toContainText("Start a new run by hand");
});

test("an answer is for the question that was shown", async ({ page, fake }) => {
  await fake("approval", { rests: true });
  await page.goto(`/runs/${LIVE}`);
  let sent: unknown;
  await page.route("**/approve", async (route) => {
    sent = route.request().postDataJSON();
    await route.continue({ postData: JSON.stringify({ asked_ms: 1 }) });
  });
  await page.getByRole("button", { name: /^Approve/ }).click();
  await expect(page.getByText(/was not approved.*asked again/)).toBeVisible();
  expect(sent).toEqual({ asked_ms: expect.any(Number) });
});

test("a long question fits a phone", async ({ page, fake }) => {
  await fake("approval", { ask: "Deploy_".repeat(28) });
  await sized(page, 390);
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("button", { name: /^Approve/ })).toBeVisible();
  await still(page, "asks");
  expect(await audit(page, "asks")).toEqual([]);
});
