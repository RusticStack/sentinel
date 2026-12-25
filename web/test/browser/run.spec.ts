import { FAILED, LIVE, runId } from "../fake/data.ts";
import { expect, test } from "./base.ts";

test("a finished run comes back to life when a job runs again", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByRole("heading", { name: "Why test failed" })).toBeVisible();
  await page.getByRole("button", { name: "Run again test" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Running");
  await expect(page.getByRole("button", { name: "Cancel test" })).toBeVisible();
  // The reason belonged to the attempt that was replaced.
  await expect(page.getByRole("heading", { name: "Why test failed" })).toHaveCount(0);

  await fake("settle", { run: FAILED, jobs: { test: "passed" }, state: "passed" });
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Passed after");
  await expect(page).toHaveTitle(/^Passed: run/);
  await expect(page.getByRole("button", { name: "Run again test" })).toBeVisible();
});

test("artifacts appear when the job that stored them settles", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByText("None yet.")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { test: "passed" }, artifacts: true });
  await expect(page.getByRole("heading", { name: "test-report" })).toBeVisible();
});

test("a job says which jobs it waits for", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByText("Waiting for other jobs: test, build")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText("Waiting for other jobs: build")).toBeVisible();
});

test("an artifact's files can be found, read and downloaded", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  await page.getByRole("button", { name: "Show files of test-report" }).click();
  await page.getByLabel("Find a file").fill("JUNIT");
  await expect(page.getByText("2 of 4 files")).toBeVisible();
  await page.getByRole("button", { name: "View junit/intake.xml" }).click();
  await expect(page.getByRole("region", { name: "Contents of junit/intake.xml" })).toContainText("contents of junit/intake.xml");
  await expect(page.getByRole("link", { name: "Download junit/store.xml" })).toHaveAttribute("href", /^\/api\/v1\/tenants\/acme\/objects\//);
  await expect(page.getByText("Not kept: quota exceeded")).toBeVisible();
});

test("canceling asks first, reports a refusal in place and gives focus back", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  const cancel = page.getByRole("button", { name: "Cancel test" });
  const dialog = page.getByRole("dialog", { name: "Cancel test?" });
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
  await page.getByRole("dialog").getByRole("button", { name: "Cancel run" }).click();
  await expect(page.getByRole("button", { name: "Canceling…" })).toBeDisabled();
});

test("an outage is said and mends itself", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  await fake("break", { match: "/events", status: 503, times: 3 });
  await fake("cut");
  await expect(page.getByText("The controller does not answer.")).toBeVisible();
  // What happens meanwhile is not lost.
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText("The controller does not answer.")).toHaveCount(0, { timeout: 15_000 });
  await expect(page.getByText("Waiting for other jobs: build")).toBeVisible();
  await fake("settle", { run: LIVE, jobs: { build: "passed" }, state: "passed" });
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Passed after");
});

test("a controller that restarts is followed again without a word", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  const opened = async () => (await fake("seen")).filter((each: string) => each.includes("/events")).length;
  await expect.poll(opened).toBe(1);
  await fake("stop");
  await expect.poll(opened).toBe(2);
  await expect(page.getByText("The controller does not answer.")).toHaveCount(0);
  await fake("settle", { run: LIVE, jobs: { test: "passed" } });
  await expect(page.getByText("Waiting for other jobs: build")).toBeVisible();
});

test("access that is taken away ends the updates for good", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  const opened = async () => (await fake("seen")).filter((each: string) => each.includes("/events")).length;
  await expect.poll(opened).toBe(1);
  await fake("revoke");
  await expect(page.getByText("Updates have stopped")).toBeVisible();
  await page.waitForTimeout(1500);
  expect(await opened()).toBe(1);
});

test("a run in every state can be opened, and says where it came from", async ({ page }) => {
  for (const [n, title] of [
    [4, /Waiting/],
    [5, /Infrastructure/i],
    [6, /Passed after/],
    [7, /Canceled/],
    [8, /Timed out/],
    [10, /Skipped/],
  ] as const) {
    await page.goto(`/runs/${runId(n)}`);
    await expect(page.getByRole("heading", { level: 1 })).toContainText(title);
  }
  await expect(page.getByRole("link", { name: "acme/storefront-web" })).toBeVisible();
  await expect(page.getByText("Describe the release process")).toBeVisible();
  await expect(page.getByText("mina-h")).toBeVisible();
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
  const problem = page.getByText("Could not read the artifacts.");
  await expect(problem).toBeVisible();
  await expect(page.getByText("This run stored no artifacts.")).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "test-report" })).toBeVisible();
  await expect(page.getByRole("link", { name: "acme/app" })).toBeVisible();
});

test("a run that is not there, or not for this reader, is a 404", async ({ page }) => {
  for (const address of [`/runs/${runId(999)}`, "/runs/nonsense"]) {
    expect((await page.goto(address))!.status()).toBe(404);
    await expect(page.getByRole("heading", { name: "Nothing here that you can see" })).toBeVisible();
  }
});

test("a finished run asks for nothing more", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  const before = (await fake("seen")).length;
  await page.waitForTimeout(2500);
  expect((await fake("seen")).length).toBe(before);
});
