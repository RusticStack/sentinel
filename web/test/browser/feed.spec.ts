import { FAILED, jobId, runId } from "../fake/data.ts";
import { UGLY } from "../fake/ugly.ts";
import { audit } from "./audit.ts";
import { expect, follows, test } from "./base.ts";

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
  await expect(failed).toContainText("PR #128");
  // One that does not start says why.
  await expect(page.locator(`[data-run="${runId(4)}"]`)).toContainText("no worker is large enough for 32 cores and 16 GiB of memory; the closest, build-1, has 16 cores and 64 GiB");
});

test("a run whose failure is allowed is neither passed nor failed, in the list, its filter and the overview", async ({ page }) => {
  await page.goto("/runs?state=allowed_failure");
  await expect(page.getByRole("button", { name: /^Status/ })).toContainText("Failed, allowed");
  const only = page.locator(rows);
  await expect(only).toHaveCount(1);
  await expect(only.getByRole("img", { name: "Failed, allowed" })).toBeVisible();
  await expect(only).toContainText("test, unit tests");
  for (const state of ["passed", "failed"]) {
    await page.goto(`/runs?state=${state}`);
    await expect(page.locator(rows).first()).toBeVisible();
    await expect(page.locator(`[data-run="${runId(13)}"]`)).toHaveCount(0);
  }
  await page.goto("/");
  await expect(page.getByText(/^\d+ runs, \d+\s?% passed, 1 with allowed failures$/)).toBeVisible();
  await expect(page.getByRole("img", { name: /runs failed, 1 with allowed failures/ })).toBeVisible();
});

test("a filter takes what is typed as soon as it opens, the first time too", async ({ page }) => {
  await page.goto("/runs");
  await ready(page);
  await page.getByRole("button", { name: /^Status/ }).click();
  await expect(page.getByRole("combobox", { name: "Find the status" })).toBeFocused();
  await page.keyboard.type("Failed, a");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/state=allowed_failure/);
});

test("a filter that opens again at once has nothing typed in it", async ({ page }) => {
  await page.goto("/runs");
  await ready(page);
  const button = page.getByRole("button", { name: /^Status/ });
  const field = page.getByRole("combobox", { name: "Find the status" });
  await button.click();
  await expect(field).toBeFocused();
  await page.keyboard.type("Failed");
  await page.keyboard.press("Escape");
  await button.click();
  await expect(field).toHaveValue("");
  await expect(field).toBeFocused();
});

test("a press anywhere in a row opens the run, on every width", async ({ page }) => {
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/runs");
    const row = page.locator(`main [data-run="${FAILED}"]`);
    await expect(row).toBeVisible();
    const { width: across, height } = (await row.boundingBox())!;
    // Its reason, and the empty end of its last line.
    for (const position of [{ x: 120, y: height - 12 }, { x: across - 8, y: 8 }]) {
      await row.click({ position, force: true });
      await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
      await page.goBack();
    }
  }
});

test("J and K move through the list and Enter opens", async ({ page }) => {
  await page.goto("/runs");
  const links = page.locator(`${rows} a`);
  await expect(links.first()).toBeVisible();
  await page.keyboard.press("j");
  await expect(links.first()).toBeFocused();
  await page.keyboard.press("j");
  await expect(links.nth(1)).toBeFocused();
  await page.keyboard.press("j");
  await expect(links.nth(2)).toBeFocused();
  await page.keyboard.press("k");
  await expect(links.nth(1)).toBeFocused();
  const address = await links.nth(1).getAttribute("href");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(address!);
});

test("filters are addresses", async ({ page }) => {
  await page.goto("/runs");
  await ready(page);
  const choose = async (filter: string, choice: string) => {
    await page.getByRole("button", { name: new RegExp(`^${filter}`) }).click();
    await page.getByRole("option", { name: choice, exact: true }).click();
  };
  await choose("Status", "Failed");
  await expect(page).toHaveURL("/runs?state=failed");
  await expect(page.locator(rows).getByRole("img", { name: "Passed" })).toHaveCount(0);
  await choose("Repository", "acme/app");
  await expect(page).toHaveURL("/runs?repository=acme%2Fapp&state=failed");
  await page.getByRole("link", { name: "Clear", exact: true }).click();
  await expect(page).toHaveURL("/runs");
  await choose("Event", "Pull request");
  await expect(page).toHaveURL("/runs?event=pull_request");
  await expect(page.locator(rows).first()).toContainText("PR #");
  await expect(page.locator(rows).filter({ hasNotText: "PR #" })).toHaveCount(0);
  await page.getByRole("link", { name: "Clear", exact: true }).click();
  await expect(page).toHaveURL("/runs");
  await choose("Pipeline", "nightly");
  await expect(page).toHaveURL("/runs?pipeline=nightly");
  await expect(page.locator(rows)).toHaveCount(1);
  await expect(page.locator(`main [data-run="${runId(5)}"]`)).toBeVisible();
  await page.getByRole("link", { name: "Clear", exact: true }).click();
  await expect(page).toHaveURL("/runs");
  await choose("Author", "Me");
  await expect(page).toHaveURL("/runs?mine=1");

  await page.goto("/?repo=acme/app");
  await expect(page).toHaveURL("/runs?repository=acme%2Fapp");
});

test("what is typed while a search is answered stays, and narrows the list that comes", async ({ page, fake }) => {
  await page.goto("/runs?repository=acme/app");
  await ready(page);
  const field = page.getByRole("searchbox", { name: "Search runs" });
  await fake("slow", { match: "/api/v1/runs?", ms: 700 });
  await field.fill("app#898");
  await field.press("Enter");
  await field.fill("nothing of this name");
  await expect(page).toHaveURL(/q=app%23898/);
  await expect(page.getByText("None of these runs matches “nothing of this name”.")).toBeVisible();
  await expect(field).toHaveValue("nothing of this name");
  await expect(field).toBeFocused();
  // To an answer without a run and back to one with runs.
  await field.press("Enter");
  await field.fill("main");
  await expect(page.getByText("No run matches")).toBeVisible();
  await expect(field).toHaveValue("main");
  await field.press("Enter");
  await expect(page).toHaveURL(/q=main/);
  await expect(page.locator(rows).first()).toBeVisible();
  await expect(field).toHaveValue("main");
  // What did not come from the field is put into it.
  await page.getByRole("button", { name: "Clear the search" }).click();
  await expect(page).not.toHaveURL(/q=/);
  await expect(field).toHaveValue("");
  await field.fill("app#898");
  await field.press("Enter");
  await expect(page).toHaveURL(/q=app%23898/);
  await page.getByRole("link", { name: "Runs", exact: true }).first().click();
  await expect(page).not.toHaveURL(/q=/);
  await expect(field).toHaveValue("");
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

  await expect(page.getByRole("heading", { name: "Pull request #128" })).toBeVisible();
  // Every page calls a run by its number, so the run that has it comes first.
  await field.fill("app#898");
  await field.press("Enter");
  await expect(page.getByRole("list", { name: "Run #898" }).getByRole("listitem")).toHaveCount(1);
  await expect(page.locator(rows)).toHaveCount(1);
  await field.fill(`http://127.0.0.1/runs/${runId(40)}/jobs/${jobId(401)}#24`);
  await field.press("Enter");
  await expect(page.locator(rows)).toHaveCount(1);
  await expect(page.locator(rows)).toHaveAttribute("data-run", runId(40));
  await field.fill("web#898");
  await field.press("Enter");
  await expect(page.getByText("No run matches")).toBeVisible();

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
    await page.goto("/runs");
    // The streamed copy is in the document, hidden, until React has taken it.
    await expect(page.locator(`main [data-run="${UGLY.matrix}"]`)).toContainText("test, 3 of 32 failed");
    found.push(...(await audit(page, "awkward runs")));
    // No row grows with what is in it.
    const tallest = await page.locator(rows).evaluateAll((all) => Math.max(...all.map((row) => row.getBoundingClientRect().height)));
    expect(tallest).toBeLessThan(64);
  }
  expect(found).toEqual([]);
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
  // What it fetches ahead once there is time, and the stream.
  await follows(fake);
  await page.waitForTimeout(6_000);
  const asked: string[] = [];
  page.on("request", (request) => request.resourceType() === "script" || asked.push(new URL(request.url()).pathname));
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
  await follows(fake);
  const show = (state: string) =>
    page.evaluate((to) => {
      Object.defineProperty(document, "visibilityState", { value: to, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  await show("hidden");
  const asked: string[] = [];
  // The parts of the page that are fetched ahead come from the browser's own idle time.
  page.on("request", (request) => request.resourceType() === "script" || asked.push(request.url()));
  await fake("settle", { run: runId(1), jobs: { test: "failed", build: "passed" }, state: "failed" });
  await page.waitForTimeout(7_000);
  expect(asked).toEqual([]);
  await show("visible");
  await expect(page.locator(`[data-run="${runId(1)}"]`).getByRole("img", { name: "Failed" })).toBeVisible();
});

test("a page about one organization follows it while another is chosen, and the rest of the work does not", async ({ page, context, fake, baseURL }) => {
  await context.addCookies([{ name: "sentinel-scope", value: "dana", url: baseURL! }]);
  const opened = async () => ((await fake("seen")) as string[]).filter((each) => each.includes("/api/v1/events"));
  for (const address of ["/repositories/repo_app", "/runs?repository=acme/app"]) {
    await fake("reset");
    await page.goto(address);
    const row = page.locator(`main [data-run="${runId(1)}"]`);
    await expect(row.getByRole("img", { name: "Running" })).toBeVisible();
    await expect.poll(opened).toContainEqual(expect.stringMatching(/\/api\/v1\/events$/));
    await fake("settle", { run: runId(1), jobs: { test: "failed", build: "passed" }, state: "failed" });
    await expect(row.getByRole("img", { name: "Failed" })).toBeVisible();
  }
  await fake("reset");
  await page.goto("/runs");
  await expect.poll(opened).toContainEqual(expect.stringMatching(/\/api\/v1\/events\?tenant=dana$/));
  expect(await opened()).not.toContainEqual(expect.stringMatching(/\/api\/v1\/events$/));
  await expect(page.locator("main")).not.toHaveText(/acme|storefront/, { useInnerText: true });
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

test("from the overview the error of a failed run is three presses away at most, from its repository one", async ({ page }) => {
  let presses = 0;
  const press = async (what: import("@playwright/test").Locator) => {
    presses++;
    await what.click();
  };
  const seen = () => expect(page.getByRole("region", { name: /^Log of/ }).getByText("assertion `left == right` failed").first()).toBeInViewport();
  await page.goto("/");
  await press(page.getByRole("complementary", { name: "Sidebar" }).getByRole("list", { name: "Repositories" }).getByRole("link", { name: /app$/ }));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("app");
  const inRepository = presses;
  await press(page.locator(`[data-run="${FAILED}"]`).getByRole("link"));
  await seen();
  expect(presses - inRepository).toBe(1);
  expect(presses).toBeLessThanOrEqual(3);

  // What failed last stands on the overview itself, and in the list of all runs.
  for (const address of ["/", "/runs"]) {
    await page.goto(address);
    await page.locator(`main [data-run="${FAILED}"]`).getByRole("link").click();
    await seen();
  }
});

test("new runs are announced while a pointer moves over the list, and come in once it is gone", async ({ page, fake }) => {
  await page.goto("/runs");
  await follows(fake);
  const first = page.locator(rows).first();
  const id = await first.getAttribute("data-run");
  const place = (await first.boundingBox())!;
  await page.mouse.move(place.x + 80, place.y + 20);
  await page.mouse.move(place.x + 90, place.y + 22);
  await fake("arrive", { runs: 3 });
  const news = page.getByRole("button", { name: "3 new runs" });
  await expect(news).toBeVisible();
  await expect(first).toHaveAttribute("data-run", id!);
  expect((await first.boundingBox())!.y).toBe(place.y);
  // The rows that stand go on meanwhile.
  await fake("settle", { run: runId(1), jobs: { test: "failed", build: "passed" }, state: "failed" });
  await expect(page.locator(`main [data-run="${runId(1)}"]`).getByRole("img", { name: "Failed" })).toBeVisible();
  await expect(first).toHaveAttribute("data-run", id!);

  await news.click();
  await expect(news).toBeHidden();
  await expect(page.locator(rows).nth(3)).toHaveAttribute("data-run", id!);

  await page.mouse.move(place.x + 80, place.y + 20);
  await fake("arrive", { runs: 2 });
  await expect(page.getByRole("button", { name: "2 new runs" })).toBeVisible();
  await page.mouse.move(place.x + 80, 5);
  await expect(page.locator(rows).nth(5)).toHaveAttribute("data-run", id!);
});

test("no row of the overview or the queue moves away from a moving pointer", async ({ page, fake }) => {
  for (const [address, list] of [["/", "main ul[aria-label='Needs you'] > li"], ["/queue", "main section > ul > li"]] as const) {
    // The stream of the page before would be taken for that of this one.
    await page.goto("about:blank");
    await fake("reset");
    await page.goto(address);
    const first = page.locator(list).first();
    await expect(first).toBeVisible();
    await follows(fake);
    const says = (await first.innerText()).split("\n")[0]!;
    const place = (await first.boundingBox())!;
    const reads = async () => ((await fake("seen")) as string[]).filter((each) => each.includes("/queue")).length;
    const before = await reads();
    await page.mouse.move(place.x + 80, place.y + 20);
    await fake("calm");
    for (let i = 0; i < 70 && (await reads()) === before; i++) {
      await page.mouse.move(place.x + 80 + (i % 9), place.y + 20);
      await page.waitForTimeout(100);
    }
    expect(await reads(), address).toBeGreaterThan(before);
    await page.mouse.move(place.x + 100, place.y + 20);
    await page.waitForTimeout(500);
    await expect(first).toContainText(says);
    await page.mouse.move(place.x + 100, 5);
    await expect(page.locator(list).filter({ hasText: says })).toHaveCount(0);
  }
});
