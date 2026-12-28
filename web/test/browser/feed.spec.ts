import { FAILED, runId } from "../fake/data.ts";
import { UGLY } from "../fake/ugly.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";

const rows = "main li[data-run]";
const ready = (page: import("@playwright/test").Page) => page.waitForFunction(() => Object.keys(document.querySelector("li[data-run]") ?? {}).some((key) => key.startsWith("__react")));

test("the list says how each run did, why it did not pass and how long it took", async ({ page }) => {
  await page.goto("/runs");
  const failed = page.locator(`[data-run="${FAILED}"]`);
  await expect(failed).toContainText("app");
  await expect(failed).toContainText("#128");
  await expect(failed.getByRole("link", { name: "Retry deliveries without starting a second run" })).toBeVisible();
  await expect(failed).toContainText("test, unit tests: assertion `left == right` failed");
  await expect(failed).toContainText("3:24");
  await expect(failed.getByRole("img", { name: "Failed" })).toBeVisible();
  // What goes on stands first, with the reason of the one that does not start.
  const now = page.getByRole("region", { name: "Now" });
  await expect(now.locator("li").first()).toContainText("no worker is large enough for 32 cores and 16 GiB of memory; the closest, build-1, has 16 cores and 64 GiB");
  await failed.getByRole("link").click();
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
});

test("a press selects a run, its title opens it, and the choice is in the address", async ({ page }) => {
  await page.goto("/runs");
  await ready(page);
  const panel = page.getByRole("complementary", { name: "Selected run" });
  const failed = page.locator(`[data-run="${FAILED}"]`);
  await failed.click({ position: { x: 300, y: 4 } });
  await expect(page).toHaveURL(`/runs?run=${FAILED}`);
  await expect(panel.getByRole("heading")).toHaveText("Retry deliveries without starting a second run");
  await expect(panel).toContainText("crates/intake/src/delivery.rs:214");
  await expect(panel.getByRole("region", { name: "Jobs" })).toContainText("deploy-to-staging");
  await panel.getByRole("link", { name: "Open the error" }).click();
  await expect(page).toHaveURL(/\?attempt=att_.*&seq=/);
  await page.goBack();
  await expect(panel.getByRole("heading")).toHaveText("Retry deliveries without starting a second run");
});

test("without room for the panel a press opens the run", async ({ page }) => {
  await page.setViewportSize({ width: 1000, height: 800 });
  await page.goto("/runs");
  await ready(page);
  await page.locator(`[data-run="${FAILED}"]`).click({ position: { x: 400, y: 4 } });
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
});

test("J and K move through the list and Enter opens", async ({ page }) => {
  // From the first row, and not from the failure that is selected unasked.
  await page.goto("/runs");
  await ready(page);
  const links = page.locator(`${rows} a`);
  await page.locator(rows).first().click({ position: { x: 300, y: 4 } });
  await page.keyboard.press("j");
  await expect(links.nth(1)).toBeFocused();
  await page.keyboard.press("j");
  await expect(links.nth(2)).toBeFocused();
  await page.keyboard.press("k");
  await expect(links.nth(1)).toBeFocused();
  await expect(page.locator(rows).nth(1)).toHaveAttribute("data-selected");
  const address = await links.nth(1).getAttribute("href");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(address!);
});

test("filters are addresses", async ({ page }) => {
  await page.goto("/runs");
  await ready(page);
  await page.getByRole("link", { name: "Failed", exact: true }).click();
  await expect(page).toHaveURL("/runs?state=failed");
  await expect(page.getByRole("region", { name: "Now" })).toHaveCount(0);
  await expect(page.locator(rows).getByRole("img", { name: "Passed" })).toHaveCount(0);

  await page.getByRole("button", { name: "All repositories" }).click();
  await page.getByRole("combobox", { name: "Find a repository" }).fill("app");
  await page.getByRole("option", { name: "acme/app" }).click();
  await expect(page).toHaveURL("/runs?repository=acme%2Fapp&state=failed");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("acme/app");

  await page.goto("/?repo=acme/app");
  await expect(page).toHaveURL("/runs?repository=acme%2Fapp");
});

test("a search finds a number, a branch, and else says how far it looked", async ({ page }) => {
  await page.goto("/runs?repository=acme/app");
  await ready(page);
  const field = page.getByRole("searchbox", { name: "Search runs" });
  await field.fill("#128");
  await expect(page.locator(rows)).toHaveCount(2);
  await field.press("Enter");
  await expect(page).toHaveURL(/q=%23128/);
  await expect(page.locator(rows)).toHaveCount(2);

  await page.goto("/runs?q=main&state=passed");
  await expect(page.locator(rows).first()).toContainText("main");
  await expect(page.getByText("is no branch")).toHaveCount(0);

  await page.goto("/runs?q=deliveries");
  await expect(page.getByText("“deliveries” is no branch, so these are the runs with it in their title, author or repository, among the 20 newest.")).toBeVisible();

  await page.goto("/runs?q=nowhere&state=failed");
  await expect(page.getByText("The filters are: failed, “nowhere”.")).toBeVisible();
  await page.getByRole("link", { name: "Clear filters" }).click();
  await expect(page).toHaveURL("/runs");
});

test("older runs join the list, up to the oldest", async ({ page }) => {
  await page.goto("/runs");
  await ready(page);
  await expect(page.locator(rows)).toHaveCount(20);
  while (await page.getByRole("link", { name: "Show older runs" }).isVisible()) {
    const before = await page.locator(rows).count();
    await page.getByRole("link", { name: "Show older runs" }).click();
    await expect.poll(() => page.locator(rows).count()).toBeGreaterThan(before);
  }
  await expect(page.getByText("These are the oldest runs.")).toBeVisible();
  expect(await page.locator(rows).evaluateAll((all) => new Set(all.map((row) => (row as HTMLElement).dataset.run)).size === all.length)).toBe(true);
});

test("the list follows its runs, and says so when it cannot", async ({ page, fake }) => {
  await page.goto("/runs");
  await ready(page);
  const live = page.locator(`[data-run="${runId(1)}"]`);
  await expect(live.getByRole("img", { name: "Running" })).toBeVisible();
  await fake("settle", { run: runId(1), jobs: { test: "failed", build: "passed" }, state: "failed" });
  await expect(live.getByRole("img", { name: "Failed" })).toBeVisible();
  const lost = page.getByText(/Not live since \d\d:\d\d\. Connecting again\./);
  // The runs cannot be read: tried again until they can.
  await fake("break", { match: "/api/v1/runs?", times: 99 });
  await fake("change", { of: ["runs"] });
  await expect(lost).toBeVisible({ timeout: 12_000 });
  await fake("mend");
  await expect(lost).toBeHidden({ timeout: 15_000 });
  // Nor does the stream come back at once.
  await fake("break", { match: "/api/v1/events", times: 3 });
  await fake("cut");
  await expect(lost).toBeVisible();
  await expect(lost).toBeHidden({ timeout: 15_000 });
});

test("a list that could not be read is not an empty list", async ({ page, fake }) => {
  await fake("break", { match: "/api/v1/runs?limit", times: 1 });
  await page.goto("/runs");
  await expect(page.getByText("Could not read your runs.")).toBeVisible();
  await expect(page.getByText("No runs yet")).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.locator(rows).first()).toBeVisible();
  await fake("empty");
  await page.reload();
  await expect(page.getByText("No runs yet")).toBeVisible();
});

test("a place or repository that the controller does not know is not found", async ({ page }) => {
  for (const address of ["/runs?after=made-up", "/runs?repository=acme/not-mine"]) {
    await page.goto(address);
    await expect(page.getByRole("heading", { name: "There is no such page, or you may not see it" })).toBeVisible();
  }
});

test("the list holds with awkward runs", async ({ page, fake }) => {
  test.setTimeout(90_000);
  await fake("ugly");
  const found: string[] = [];
  for (const width of [320, 768, 1280, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`/runs?run=${UGLY.matrix}`);
    // The streamed copy is in the document, hidden, until React has taken it.
    await expect(page.locator(`main [data-run="${UGLY.matrix}"]`)).toContainText("test, 3 of 32 failed");
    found.push(...(await audit(page, "awkward runs")));
    // No row grows with what is in it.
    const tallest = await page.locator(rows).evaluateAll((all) => Math.max(...all.map((row) => row.getBoundingClientRect().height)));
    expect(tallest).toBeLessThan(width < 1024 ? 90 : 56);
  }
  expect(found).toEqual([]);
  await expect(page.getByRole("complementary", { name: "Selected run" })).toContainText("And 33 passed, 4 skipped");
});

test("the newest failure is selected until somebody chooses, and otherwise the first run", async ({ page, fake }) => {
  await page.goto("/runs");
  const panel = page.getByRole("complementary", { name: "Selected run" });
  const failed = await page.locator(rows).filter({ has: page.getByRole("img", { name: /^(Failed|Timed out|Infrastructure failed)$/ }) }).first().getAttribute("data-run");
  await expect(page.locator("[data-run][data-selected]")).toHaveAttribute("data-run", failed!);
  await expect(panel).toContainText("Failed");
  // Another one that fails while somebody reads does not take its place.
  await ready(page);
  await fake("settle", { run: runId(1), jobs: { test: "failed", build: "passed" }, state: "failed" });
  await expect(page.locator(`[data-run="${runId(1)}"]`).getByRole("img", { name: "Failed" })).toBeVisible();
  await expect(page.locator("[data-run][data-selected]")).toHaveAttribute("data-run", failed!);

  await page.goto("/runs?state=passed");
  await expect(page.locator(rows).first()).toHaveAttribute("data-selected");
});

test("no name of a repository is cut to make room for its number", async ({ page, fake }) => {
  await fake("ugly");
  for (const width of [390, 1024, 1280, 1440, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/runs");
    const cut = await page.locator(`${rows} span[title*="/"] > :first-child`).evaluateAll((names) => names.filter((name) => name.scrollWidth > name.clientWidth).map((name) => name.textContent));
    expect(cut, `at ${width}`).toEqual([]);
  }
});

test("a run that passes its usual time while the page loads is no error", async ({ page, fake }) => {
  await fake("ugly");
  // The browser then believes that its script runs eight seconds after the server wrote the page: past the usual time
  // of a run that the server saw before it.
  await page.addInitScript(() => {
    const real = performance.now.bind(performance);
    performance.now = () => real() + 8_500;
  });
  await fake("usual", { run: UGLY.overdue, passed_in_ms: 5_000 });
  await page.goto("/runs?state=active");
  await ready(page);
  await expect(page.locator(`[data-run="${UGLY.overdue}"]`)).toContainText("longer than usual");
});

test("a page that nobody touches asks for nothing, and reads once when something changed", async ({ page, fake }) => {
  test.setTimeout(90_000);
  await page.goto("/runs");
  await ready(page);
  // What it fetches ahead once there is time, and the stream.
  await page.waitForTimeout(6_000);
  const asked: string[] = [];
  page.on("request", (request) => asked.push(new URL(request.url()).pathname));
  await page.waitForTimeout(35_000);
  expect(asked).toEqual([]);

  // Three changes together are one read of each part that they are about.
  for (const of of ["runs", "queue", "runs"]) await fake("change", { of: [of] });
  await expect.poll(() => asked).toContain("/aggregate/shell");
  await page.waitForTimeout(5_000);
  expect(asked.filter((path) => path === "/aggregate/shell").length).toBeLessThanOrEqual(2);
});

test("a tab that nobody sees asks for nothing and catches up when it is seen", async ({ page, fake }) => {
  await page.goto("/runs");
  await ready(page);
  await page.waitForTimeout(3_000);
  const show = (state: string) =>
    page.evaluate((to) => {
      Object.defineProperty(document, "visibilityState", { value: to, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  await show("hidden");
  const asked: string[] = [];
  page.on("request", (request) => asked.push(request.url()));
  await fake("settle", { run: runId(1), jobs: { test: "failed", build: "passed" }, state: "failed" });
  await page.waitForTimeout(7_000);
  expect(asked).toEqual([]);
  await show("visible");
  await expect(page.locator(`[data-run="${runId(1)}"]`).getByRole("img", { name: "Failed" })).toBeVisible();
});

test("the tabs of a browser hear of changes over one connection, and a hidden one hands it on", async ({ page, context, fake }) => {
  const opened = async () => (await fake("seen")).filter((each: string) => each.includes("/api/v1/events")).length;
  const first = page.locator(`[data-run="${runId(1)}"]`);
  await page.goto("/runs");
  await ready(page);
  await expect.poll(opened).toBe(1);
  const other = await context.newPage();
  await other.goto("/queue");
  await other.waitForTimeout(3_000);
  expect(await opened()).toBe(1);
  await expect(other.getByRole("heading", { level: 1 })).toHaveText("Six jobs wait, one needs somebody");

  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect.poll(opened, { timeout: 10_000 }).toBe(2);
  await fake("calm");
  await expect(other.getByRole("heading", { level: 1 })).not.toHaveText("Six jobs wait, one needs somebody");
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(first).toHaveCount(0);
  expect(await opened()).toBe(2);
});
