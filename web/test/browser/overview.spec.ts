import { FAILED, runId, world } from "../fake/data.ts";
import { office } from "../fake/office.ts";
import { audit } from "./audit.ts";
import { expect, follows, listening, test } from "./base.ts";

const heading = "main h1, main h2";

test("the overview says in one sentence what is broken, and leads to the error", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator(heading).first()).toHaveText(/failed, one job has nowhere to run, .*in progress$/);
  const needs = page.getByRole("list", { name: "Needs you" });
  await expect(needs.getByRole("listitem").first()).toContainText("a retried delivery must not start a second run");
  await needs.getByRole("listitem").first().getByRole("link").click();
  await expect(page).toHaveURL(new RegExp(FAILED));
});

test("the overview counts every failing branch, and leads to those it does not list", async ({ page, fake }) => {
  await fake("ugly");
  await page.goto("/");
  await page.getByRole("button", { name: /^\d+ more$/ }).click();
  const all = page.getByRole("link", { name: /^All \d+ failing repositories$/ });
  const failing = Number((await all.textContent())!.match(/\d+/)![0]);
  expect(failing).toBeGreaterThan(12);
  const said = Number((await page.locator(heading).first().textContent())!.match(/^\d+/)![0]);
  expect(said).toBeGreaterThanOrEqual(failing);
  await all.click();
  await expect(page.getByRole("heading", { name: `Failing ${failing}`, exact: true })).toBeVisible();
});

test("a repository whose default branch nobody knows is never shown as passed", async ({ page, fake }) => {
  await fake("ugly");
  await page.goto("/repositories?show=500");
  const unnamed = page.getByRole("list", { name: "Default branch not known" }).getByRole("listitem");
  await expect(unnamed.first()).toContainText("newest run passed on feature/");
  await expect(unnamed.getByRole("img", { name: "Passed" })).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Failing", exact: true }).getByText("on feature/").first()).toBeVisible();
  await unnamed.first().getByRole("link").click();
  await expect(page.getByText(/^Default branch not known, newest run passed on feature\//)).toBeVisible();
});

test("on a phone the branch of a repository without a known default branch is read whole", async ({ page, fake }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await fake("ugly");
  for (const [path, text] of [["/repositories?show=500", /^newest run passed on feature\//], ["/", /^failed on feature\//]] as const) {
    await page.goto(path);
    const words = page.locator("main").getByText(text).first();
    await words.scrollIntoViewIfNeeded();
    await expect(words).toBeVisible();
    expect(await words.evaluate((each) => each.scrollHeight <= each.clientHeight && each.scrollWidth <= each.clientWidth), path).toBe(true);
  }
});

test("a scheduled run that fails is called that, and leads to that run", async ({ page, fake }) => {
  await fake("ugly");
  await page.goto("/repositories?show=500");
  const rows = page.getByRole("list", { name: "Failing", exact: true }).getByRole("listitem");
  const row = rows.filter({ hasText: /(main|trunk): the scheduled run timed out/ }).first();
  await expect(row).toBeVisible();
  await expect(page.getByText(/(main|trunk), started by hand/).first()).toBeVisible();
  await row.getByRole("link").click();
  const words = page.locator("main").getByRole("link", { name: "the scheduled run timed out", exact: true });
  await expect(words).toHaveAttribute("href", /^\/runs\/run_u\d+$/);
  await page.goto("/");
  const needs = page.getByRole("list", { name: "Needs you" });
  await listening(page, '[aria-label="Needs you"] > li > button');
  await page.getByRole("button", { name: /^\d+ more$/ }).click();
  await expect(needs.getByRole("listitem").filter({ hasText: "the scheduled run timed out" }).first().getByRole("link").first()).toHaveAttribute("href", /^\/runs\/run_u\d+$/);
});

test("a big screen has the repositories beside the runs, and the page begins at the sidebar", async ({ page }) => {
  await page.setViewportSize({ width: 2560, height: 1300 });
  await page.goto("/");
  const box = async (name: string) => (await page.locator("#main").getByRole("heading", { name, exact: true }).boundingBox())!;
  const [running, repositories] = [await box("Running now"), await box("Repositories")];
  expect(repositories.x).toBeGreaterThan(running.x + 400);
  expect((await page.locator("#main").boundingBox())!.x).toBe(232);
});

test("the overview follows what the controller says", async ({ page, fake }) => {
  await page.goto("/");
  await expect(page.getByRole("list", { name: "Needs you" })).toBeVisible();
  await fake("calm");
  await fake("change", { of: ["runs", "queue", "workers", "repositories"] });
  await expect(page.locator(heading).first()).toHaveText("Nothing needs you", { timeout: 15_000 });
});

test("the overview never says that all is well when it could not read everything", async ({ page, fake }) => {
  await fake("calm");
  await fake("break", { match: "/queue", times: 99 });
  await page.goto("/");
  await expect(page.locator(heading).first()).toHaveText(/^Not everything could be read/);
  await expect(page.getByText(/Could not read .*the queue/)).toBeVisible();
  await expect(page.getByText("Nothing needs you")).toHaveCount(0);
});

test.describe("before the first run", () => {
  const steps = (page: import("@playwright/test").Page) => page.getByRole("list", { name: "Steps" }).getByRole("listitem");
  const next = (page: import("@playwright/test").Page) => page.locator("main [aria-current=step]");

  test("the overview is the way to it, and moves on by itself", async ({ page, fake }) => {
    const { NO_PIPELINE } = await import("../fake/sources.ts");
    await fake("office", { admin: true, platform: true });
    await fake("empty", { repositories: [], workers: 0 });
    await page.goto("/");
    await expect(page.locator(heading).first()).toHaveText("Three steps to the first run");
    await expect(next(page).getByRole("link", { name: "Connect GitHub" })).toHaveAttribute("href", "/organizations/acme/github");
    await expect(next(page).getByRole("link", { name: "Use another Git server" })).toHaveAttribute("href", "/organizations/acme/add-repositories/git");

    await fake("account", { app: (await import("../fake/account.ts")).APP });
    await page.reload();
    await expect(next(page).getByRole("link", { name: "Add a repository" })).toHaveAttribute("href", "/organizations/acme/add-repositories");

    const acme = world().repositories.acme!.filter(({ name }) => name === "infrastructure");
    await fake("session", { repositories: { acme } });
    await fake("change", { of: ["repositories"] });
    await expect(page.locator(heading).first()).toHaveText("Two steps to the first run", { timeout: 15_000 });
    await expect(steps(page).first()).toContainText("acme/infrastructure");
    await expect(next(page).getByRole("link", { name: "Add a worker" })).toHaveAttribute("href", "/workers/add");

    await fake("office", { set: { workers: office().workers.slice(0, 1) } });
    await expect(page.locator(heading).first()).toHaveText("One step to the first run", { timeout: 15_000 });
    await expect(next(page)).toContainText(`“${NO_PIPELINE.starters[0]!.title}” fits what is in it, because of Cargo.toml.`);
    await expect(next(page).getByRole("link", { name: "Choose its pipeline" })).toHaveAttribute("href", /^\/repositories\/repo_infra\/settings|open=acme(\/|%2F)infrastructure/);

    await fake("reset");
    await fake("change", { of: ["runs"] });
    await expect(page.locator(heading).first()).toHaveText(/failed, .*in progress$/, { timeout: 15_000 });
  });

  test("one change makes the page once more, and not again and again", async ({ page, fake }) => {
    await fake("empty", { repositories: [], workers: 0 });
    await page.goto("/");
    await expect(steps(page)).toHaveCount(3);
    let made = 0;
    page.on("request", (request) => (made += Number(request.url().includes("_rsc") && new URL(request.url()).pathname === "/")));
    await fake("change", { of: ["repositories"] });
    await expect.poll(() => made).toBeGreaterThan(0);
    await page.waitForTimeout(3000);
    expect(made).toBeLessThanOrEqual(2);
  });

  test("somebody who may do none of it is told who does", async ({ page, fake }) => {
    await fake("session", { tenants: [{ slug: "acme", role: "developer", kind: "organization", membership: "app" }] });
    await fake("empty", { repositories: [], workers: 0 });
    await page.goto("/");
    await expect(next(page)).toContainText(/Somebody who administers .* does this\./);
    await expect(page.locator("main").getByRole("link")).toHaveCount(0);
  });

  test("who administers only an organization goes on with the pipeline while somebody else adds the worker", async ({ page, fake }) => {
    await fake("office", { admin: true });
    await fake("empty", { repositories: ["infrastructure"], workers: 0 });
    await page.goto("/");
    await expect(page.locator(heading).first()).toHaveText("Two steps to the first run");
    await expect(steps(page).nth(1)).toContainText("Somebody who administers this Sentinel has to add one");
    await expect(steps(page).nth(1).getByRole("link")).toHaveCount(0);
    await expect(next(page).getByRole("link", { name: "Choose its pipeline" })).toBeVisible();
  });

  test("a worker that is offline is not a worker", async ({ page, fake }) => {
    const [worker] = office().workers;
    await fake("office", { admin: true, platform: true, set: { workers: [{ ...worker, connected: false }] } });
    await fake("empty", { repositories: ["app"] });
    await page.goto("/");
    await expect(next(page).getByRole("heading")).toHaveText("Get a worker ready");
    await expect(next(page).getByRole("link", { name: `See ${worker!.name}` })).toBeVisible();
  });
});

test("what no change is told of is read again when the page is shown again", async ({ page, fake }) => {
  await page.goto("/");
  await expect(page.getByRole("list", { name: "Needs you" })).toBeVisible();
  const asked = async () => ((await fake("seen")) as string[]).filter((each) => each.includes("/storage?")).length;
  const before = await asked();
  expect(before).toBeGreaterThan(0);
  // A page that is shown before that was read a moment ago.
  await follows(fake);
  const show = (state: string) =>
    page.evaluate((state) => {
      Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  await show("hidden");
  await show("visible");
  await expect.poll(asked, { timeout: 15_000 }).toBeGreaterThan(before);
});

test("the overview and the queue hold with awkward data", async ({ page, fake }) => {
  test.setTimeout(120_000);
  await fake("ugly");
  const found: string[] = [];
  for (const [address, there] of [["/", "Running now"], ["/queue", "Start by themselves"]] as const) {
    for (const width of [320, 768, 1280, 1920]) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(address);
      await expect(page.locator("main").getByText(there)).toBeVisible();
      found.push(...(await audit(page, `awkward ${address}`)));
    }
  }
  expect(found).toEqual([]);
});

test("a machine without work of the reader's is not called idle to a member, for it may be busy for others", async ({ page, fake }) => {
  await fake("me", { super_admin: false });
  await page.goto("/");
  const workers = page.locator("main").getByRole("region", { name: "Workers" });
  await expect(workers.getByRole("listitem").first()).toBeVisible();
  await expect(workers.getByText("Idle", { exact: true })).toHaveCount(0);
});

test("somebody who may only read is offered no new run", async ({ page, fake }) => {
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Run failed jobs again" })).toBeVisible();
  await fake("session", { tenants: [{ slug: "acme", role: "reader", kind: "organization", membership: "app" }] });
  await page.reload();
  await expect(page.getByRole("list", { name: "Needs you" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run failed jobs again" })).toHaveCount(0);
});

test("an old address of one repository leads to its runs", async ({ page }) => {
  await page.goto("/?repo=acme/app");
  await expect(page).toHaveURL(/\/runs\?.*app/);
});

test("the queue says in its rows why each job waits, and leads to the worker that comes nearest", async ({ page }) => {
  await page.goto("/queue");
  await expect(page.locator(heading).first()).toHaveText("Six jobs wait, one needs somebody");
  const stuck = page.getByRole("region", { name: "Need somebody" }).locator("li:has([data-opens])");
  await expect(stuck).toHaveCount(1);
  await expect(stuck).toContainText("lint: no worker is large enough for 32 cores and 16 GiB of memory; the closest, build-1, has 16 cores and 64 GiB");
  await expect(stuck).toContainText("Add a larger worker, or give the job less under resources in the pipeline.");
  await stuck.getByRole("link", { name: "build-1" }).click();
  await expect(page).toHaveURL(/\/workers\/wrk_/);
});

test("a press anywhere in a row opens its page, and so does Enter after J and K", async ({ page }) => {
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/queue");
    // On words that are no link. `force`: the area of the row's link lies over them, which is the point.
    await expect(page.getByText("no worker is large enough")).toBeVisible();
    await page.getByText("no worker is large enough").click({ position: { x: 4, y: 4 }, force: true });
    await expect(page).toHaveURL(new RegExp(`/runs/${runId(4)}`));
    await page.goto("/workers");
    await page.getByRole("row", { name: /build-1/ }).getByText(/of 16/).click({ force: true });
    await expect(page).toHaveURL(/\/workers\/wrk_/);
  }
  await page.setViewportSize({ width: 1440, height: 800 });
  await page.goto("/queue");
  const rows = page.locator("main [data-opens]");
  await expect(rows.first()).toBeVisible();
  await page.keyboard.press("j");
  await expect(rows.first()).toBeFocused();
  await page.keyboard.press("j");
  await expect(rows.nth(1)).toBeFocused();
  await page.keyboard.press("k");
  await expect(rows.first()).toBeFocused();
  await expect(page).toHaveURL(/\/queue$/);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/runs/${runId(4)}`));
});

test("the queue follows, and an empty one says what it would show", async ({ page, fake }) => {
  await page.goto("/queue");
  await expect(page.getByText("Six jobs wait")).toBeVisible();
  await fake("office", { set: { queue: { acme: { jobs: [], total: 0, paused: "disk_below_watermark" }, dana: { jobs: [], total: 0, paused: null } } } });
  await fake("change", { of: ["queue"] });
  await expect(page.getByText("Nothing waits")).toBeVisible();
  await expect(page.getByText("is listed here with its reason")).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "No new work starts at the moment" })).toContainText("the controller is short of disk space");
});

test("a queue that could not be read is named and the others are shown", async ({ page, fake }) => {
  await fake("break", { match: "/queue?limit=100&tenant=dana", times: 99 });
  await page.goto("/queue");
  await expect(page.getByText("Could not read the queue of dana.")).toBeVisible();
  await expect(page.getByText("lint: no worker is large enough")).toBeVisible();
  await fake("break", { match: "/queue", times: 99 });
  await page.reload();
  await expect(page.getByText("The queue could not be read")).toBeVisible();
  await expect(page.getByText("Nothing waits")).toHaveCount(0);
});

test("on a very wide screen a page begins at the sidebar and ends before the window, a log takes all of it, and what is said of a repository stands together", async ({ page }) => {
  await page.setViewportSize({ width: 3440, height: 1400 });
  const box = async (selector: string) => (await page.locator(selector).first().boundingBox())!;
  await page.goto("/repositories");
  const main = await box("#main");
  expect([main.x, main.width]).toEqual([232, 2400]);
  const frame = await box(".shell-frame");
  expect([frame.x, frame.width]).toEqual([main.x, main.width]);
  const row = page.locator("#main li a").first();
  const [name, last] = [(await row.locator("span").first().boundingBox())!, (await row.locator("> span").last().boundingBox())!];
  expect(last.x + last.width - name.x).toBeLessThan(1536);
  await page.goto(`/runs/${FAILED}`);
  expect((await box("#main")).width).toBe(3440 - 232 - 8);
});

test("what waits for the reader's approval comes first on the overview, and is marked in the lists", async ({ page, fake }) => {
  await fake("calm");
  await page.goto("/");
  await fake("reset");
  await fake("approval", { rests: true });
  const first = page.getByRole("list", { name: "Needs you" }).getByRole("listitem").first();
  await expect(first).toContainText("Deploy to production?", { timeout: 15_000 });
  await expect(page.locator(heading).first()).toHaveText(/^One job waits for your approval/);
  // It is said once: nothing of it runs.
  await expect(page.locator("main li[data-run]").filter({ hasText: "Waits for approval" })).toHaveCount(0);
  await first.getByRole("link").click();
  await expect(page.getByRole("region", { name: "Waits for approval" })).toBeVisible();
  await page.goto("/runs");
  await expect(page.locator("main li[data-run]").filter({ hasText: "Waits for approval" })).toContainText("#899");
});
