import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { attemptId, FAILED_ATTEMPT } from "../fake/data.ts";
import { BOT, HIDDEN_WORKER, REMOTE_WORKER } from "../fake/office.ts";
import { expect, test } from "./base.ts";

const PAGES = [
  "/queue",
  "/workers",
  `/workers/${REMOTE_WORKER}`,
  `/workers/${HIDDEN_WORKER}`,
  "/workers/add",
  "/history",
  "/history?repo=acme/app",
  "/history?repo=acme/app&job=test",
  "/history/failures?repo=acme/app",
  "/history/waits?repo=acme/app",
  `/history/compare?repo=acme/app&base=${attemptId(31)}&head=${FAILED_ATTEMPT}`,
  "/history/search?repo=acme/app&q=panicked",
  "/history/flaky?repo=acme/app",
  "/repositories",
  ...["app", "app&tab=insights", "app&tab=settings", "infrastructure&tab=settings", "storefront-web&tab=settings"].map((page) => `/repositories?open=acme/${page}`),
  "/organizations",
  ...["", "/members", "/invitations", "/repositories", "/add-repositories", "/add-repositories/git", "/secrets", "/secrets?repo=app", "/service-accounts", `/service-accounts/${BOT}`, "/storage", "/storage?edit=app", "/runner", "/runner?repo=app", "/activity"].map((section) => `/organizations/acme${section}`),
  ...["", "/applications", "/registration", "/pools", "/storage", "/servers", "/audit", "/log"].map((section) => `/platform${section}`),
];

const RULES = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"];

async function judge(page: Page, name: string, within?: string): Promise<string[]> {
  const axe = new AxeBuilder({ page }).withTags(RULES);
  const { violations } = await (within ? axe.include(within) : axe).analyze();
  const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  return [...violations.map(({ id, nodes }) => `${name}: ${id}: ${nodes[0]!.html.slice(0, 200)}`), ...(sideways > 0 ? [`${name}: scrolls sideways by ${sideways} px`] : [])];
}

for (const theme of ["light", "dark"] as const) {
  for (const address of PAGES) {
    test(`${address} passes the accessibility rules in the ${theme} theme`, async ({ page, fake }) => {
      await fake("office", { admin: true, platform: true });
      await page.emulateMedia({ colorScheme: theme });
      const found: string[] = [];
      for (const width of [360, 768, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        await page.goto(address);
        // A page without its heading is still being sent.
        await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
        await page.waitForTimeout(150);
        found.push(...(await judge(page, `at ${width}`)));
      }
      expect(found).toEqual([]);
    });
  }
}

const DIALOG = "dialog[open], [role=dialog], [role=alertdialog]";

for (const [address, opener, entry] of [
  [`/workers/${REMOTE_WORKER}`, "Actions for build-1", "Remove"],
  ["/organizations/acme/members", "Add people"],
  ["/repositories?open=acme/app&tab=settings", "Set access"],
  ["/repositories?open=acme/storefront-web&tab=settings", "Change"],
  ["/repositories?open=acme/storefront-web&tab=settings", "Change what storefront-web may use"],
  ["/organizations/acme/members", "More about Rui Tavares", "Remove from acme"],
  ["/organizations/acme/secrets", "More about NPM_TOKEN", "Repositories that get it"],
  ["/organizations/acme/secrets?repo=app", "Add a secret"],
  [`/organizations/acme/service-accounts/${BOT}`, "Issue a token"],
  ["/platform", "Create an organization"],
  ["/platform", "More about northwind", "Suspend"],
  ["/platform/pools", "Create a pool"],
  ["/platform/pools", "Change who may use default"],
  ["/platform/registration", "Remove example.test"],
] as [string, string, string?][]) {
  test(`so does the dialog behind “${entry ?? opener}” on ${address}`, async ({ page, fake }) => {
    await fake("office", { admin: true, platform: true, proven: false });
    await page.setViewportSize({ width: 360, height: 740 });
    await page.goto(address);
    await page.getByRole("button", { name: opener, exact: true }).click();
    if (entry) await page.getByRole("menuitem", { name: entry }).click();
    await expect(page.locator(DIALOG)).toBeVisible();
    await page.waitForTimeout(300);
    expect(await judge(page, opener, DIALOG)).toEqual([]);
  });
}

test("so does the last step before something final", async ({ page, fake }) => {
  await fake("office", { admin: true, platform: true, proven: false });
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto("/organizations/acme/secrets");
  await page.getByRole("button", { name: "More about NPM_TOKEN" }).click();
  await page.getByRole("menuitem", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Continue" }).click();
  await expect(page.getByLabel("Your password")).toBeVisible();
  await page.waitForTimeout(300);
  expect(await judge(page, "the last step", DIALOG)).toEqual([]);
});

test("nothing on them moves while they load", async ({ page, fake }) => {
  await fake("office", { admin: true, platform: true });
  for (const address of ["/queue", "/workers", "/history?repo=acme/app", "/organizations/acme/storage", "/platform"]) {
    await page.goto(address);
    await page.waitForTimeout(800);
    const shift = await page.evaluate(
      () =>
        new Promise<number>((resolve) => {
          let total = 0;
          new PerformanceObserver((list) => {
            for (const entry of list.getEntries() as (PerformanceEntry & { value: number; hadRecentInput: boolean })[]) if (!entry.hadRecentInput) total += entry.value;
          }).observe({ type: "layout-shift", buffered: true });
          setTimeout(() => resolve(total), 100);
        }),
    );
    expect(shift, address).toBeLessThan(0.1);
  }
});

test("a form works with the keyboard alone at 360 pixels", async ({ page, fake }) => {
  await fake("office", { admin: true });
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto("/organizations/acme/members");
  await page.getByRole("link", { name: "Service accounts" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Service accounts" })).toBeVisible();
  await page.getByRole("button", { name: "Create account" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Name", { exact: true })).toBeFocused();
  await page.keyboard.type("night-bot");
  await page.keyboard.press("Tab");
  await page.keyboard.press("ArrowUp");
  await expect(page.getByRole("radio", { name: /^Reader/ })).toBeChecked();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "night-bot" })).toBeVisible();
});
