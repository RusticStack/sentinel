import { FAILED, LIVE, runId } from "../fake/data.ts";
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

test("an installation without runs is told how the first one starts", async ({ page, fake }) => {
  await fake("empty");
  await page.goto("/");
  await expect(page.locator(heading).first()).toHaveText("No runs yet");
  await expect(page.getByText("Push to a connected repository")).toBeVisible();
  await fake("empty", { repositories: true });
  await page.reload();
  await expect(page.getByText("its next push is the first run")).toBeVisible();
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

test("the queue says why each run waits, what will not start by itself, and which worker would do", async ({ page }) => {
  await page.goto("/queue");
  await expect(page.locator(heading).first()).toHaveText("Six jobs wait, one needs somebody");
  const stuck = page.getByRole("region", { name: "Need somebody" }).getByRole("listitem");
  await expect(stuck).toHaveCount(1);
  await expect(stuck).toContainText("lint: no worker is large enough, the closest is 16 cores short");
  const panel = page.getByRole("complementary", { name: "Selected run" });
  await expect(panel).toContainText("It needs 32 cores, 16 GiB.");
  await expect(panel.getByRole("link", { name: /build-1/ })).toContainText("16 cores short");
  // The next one, and its address with it.
  await page.keyboard.press("j");
  await expect(panel).toContainText("Workers for build");
  await expect(panel.getByRole("link", { name: /build-1/ })).toContainText("Busy, 4 cores short now");
  await expect(page).toHaveURL(new RegExp(`run=${LIVE}`));
  await panel.getByRole("link", { name: "Open run" }).click();
  await expect(page).toHaveURL(new RegExp(`/runs/${LIVE}`));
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
