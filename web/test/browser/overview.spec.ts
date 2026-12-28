import { FAILED, LIVE, runId, world } from "../fake/data.ts";
import { office } from "../fake/office.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";

const heading = "main h1, main h2";

test("the overview says in one sentence what is broken, and leads to the error", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator(heading).first()).toHaveText(/failed, one job has nowhere to run, .*in progress$/);
  const needs = page.getByRole("list", { name: "Needs you" });
  await expect(needs.getByRole("listitem").first()).toContainText("a retried delivery must not start a second run");
  await needs.getByRole("link", { name: "Open the error" }).first().click();
  await expect(page).toHaveURL(new RegExp(FAILED));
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
    await expect(next(page).getByRole("link", { name: "Choose its pipeline" })).toHaveAttribute("href", "/organizations/acme/repositories/infrastructure");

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

test("a platform administrator compares workers by what everybody uses of them", async ({ page, fake }) => {
  await fake("office", { platform: true });
  await page.goto(`/queue?run=${LIVE}`);
  const panel = page.getByRole("complementary", { name: "Selected run" });
  await expect(panel).toContainText(/the workers that could run it are busy/i);
  await expect(panel.getByRole("link", { name: /build-1/ })).toContainText("Busy, 4 cores short now");
});

test("the queue says why each run waits, what will not start by itself, and which worker would do", async ({ page }) => {
  await page.goto("/queue");
  await expect(page.locator(heading).first()).toHaveText("Six jobs wait, one needs somebody");
  const stuck = page.getByRole("region", { name: "Need somebody" }).getByRole("listitem");
  await expect(stuck).toHaveCount(1);
  await expect(stuck).toContainText("lint: no worker is large enough for 32 cores and 16 GiB of memory; the closest, build-1, has 16 cores and 64 GiB");
  const panel = page.getByRole("complementary", { name: "Selected run" });
  await expect(panel).toContainText("It needs 32 cores, 16 GiB.");
  await expect(panel.getByRole("link", { name: /build-1/ })).toContainText("16 cores short");
  // The next one, and its address with it.
  await page.keyboard.press("j");
  await expect(panel).toContainText("Workers for build");
  // What others use of it is for platform administrators.
  await expect(panel.getByRole("link", { name: /build-1/ })).toContainText(/Large enough|Your jobs use it/);
  await expect(page).toHaveURL(new RegExp(`run=${LIVE}`));
  await panel.getByRole("link", { name: "Open run" }).click();
  await expect(page).toHaveURL(new RegExp(`/runs/${LIVE}`));
});

test("a job that asks for labels compares the workers by what they lack", async ({ page, fake }) => {
  await fake("ugly");
  await page.goto("/queue");
  const panel = page.getByRole("complementary", { name: "Selected run" });
  await expect(panel).toContainText("It needs 16 cores, 16 GiB, arm64, and the labels machine-room-2-with-the-signing-hardware and release.");
  await expect(panel.getByRole("link", { name: /^arm-/ }).first()).toContainText("Lacks machine-room-2-with-the-signing-hardware and release");
});

test("below the width of the panel a press opens the run", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto("/queue");
  await page.getByText("lint: no worker is large enough").click();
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

test("what a job needs is asked again after it could not be read", async ({ page, fake }) => {
  await fake("break", { match: "/pipeline", times: 1 });
  await page.goto("/queue");
  await expect(page.getByText("Could not read what lint needs.")).toBeVisible();
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("Workers for lint")).toBeVisible();
});
