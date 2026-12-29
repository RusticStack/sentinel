/**
 * What the owner of ninety repositories does, from the first page on, and how many presses it takes. Typing is none.
 * A number that goes up is a decision, not a detail.
 */
import type { Locator, Page } from "@playwright/test";
import { LAST_PUSH } from "../fake/ninety.ts";
import { expect, test } from "./base.ts";

test.beforeEach(async ({ page, fake }) => {
  await fake("ninety");
  await page.goto("/");
  await expect(page.locator("h1")).toContainText("failed");
});

function counted() {
  let presses = 0;
  return {
    async press(...on: Locator[]) {
      for (const each of on) {
        await each.click();
        presses++;
      }
    },
    presses: () => presses,
  };
}

const side = (page: Page, name: string) => page.getByRole("complementary", { name: "Sidebar" }).getByRole("link", { name, exact: true });
/** Its name says the state of the default branch first. */
const repository = (page: Page, name: string) => page.getByRole("list", { name: "Repositories" }).getByRole("link", { name: new RegExp(` ${name}$`) });
async function jumpTo(page: Page, text: string) {
  await page.getByRole("button", { name: /^Jump to/ }).click();
  await page.getByRole("dialog").getByRole("combobox").fill(text);
}
const link = (page: Page, name: string | RegExp) => page.locator("main").getByRole("link", { name }).first();
const button = (page: Page, name: string | RegExp) => page.getByRole("button", { name }).first();

test("my last push, why it failed, and again", async ({ page }) => {
  const { press, presses } = counted();
  await press(link(page, "Take the voucher off before the tax"));
  await expect(page.getByText("test failed, to rerun pass `-p store`").first()).toBeVisible();
  expect(presses(), "to the error").toBe(1);
  await press(button(page, "Run failed jobs again"));
  await expect(page.getByRole("button", { name: "Cancel run" })).toBeVisible();
  expect(presses(), "again").toBe(2);
});

for (const width of [1440, 390]) {
  test(`from a red check on GitHub to the error, again, and to the repository, ${width} wide`, async ({ page }) => {
    const { press, presses } = counted();
    await page.setViewportSize({ width, height: 844 });
    // The address that a check carries.
    await page.goto(`/runs/${LAST_PUSH}`);
    await expect(page.getByRole("region", { name: "Why it failed" })).toBeInViewport();
    await expect(page.getByRole("region", { name: /^Log of/ }).locator(".log-row.bg-fail-tint").first()).toBeInViewport();
    expect(presses(), "to the error").toBe(0);
    // It has a name on a phone too, and nothing beside it does the same.
    await expect(page.getByRole("button", { name: /^Run .*again/ })).toHaveCount(1);
    await press(button(page, /^Run .*again/));
    await expect(page.getByRole("button", { name: "Cancel run" })).toBeVisible();
    await press(page.locator('main a[href^="/repositories/"]').first());
    await expect(page.locator("main li[data-run]").first()).toBeVisible();
    expect(presses(), "again, and to the repository").toBe(2);
  });
}

test("a run is canceled", async ({ page }) => {
  const { press, presses } = counted();
  await press(link(page, "Split an order by warehouse"), button(page, "Cancel run"), page.getByRole("alertdialog").getByRole("button", { name: "Cancel run" }));
  await expect(page.getByRole("button", { name: "Canceling…" })).toBeVisible();
  expect(presses()).toBe(3);
});

test("the file that a run made", async ({ page }) => {
  const { press, presses } = counted();
  await press(repository(page, "shop"), link(page, "Show the delivery date in the cart"));
  await expect(page.locator("main").getByText("release-binaries").first()).toBeVisible();
  expect(presses(), "to the list of its files").toBe(2);
});

test("thirty repositories at once, and which have no pipeline yet", async ({ page, fake }) => {
  const { press, presses } = counted();
  await press(side(page, "All repositories"), button(page, "Add repositories"), page.getByRole("menuitem", { name: "To acme" }), page.getByRole("checkbox", { name: "Choose all 30 of acme" }), button(page, "Add 30 repositories"));
  await expect(page.getByRole("rowheader", { name: /^No pipeline yet/ })).toContainText("29");
  await expect(page.getByRole("rowheader", { name: /^Ready/ })).toContainText("9");
  expect(presses()).toBe(5);
  expect((await fake("changes"))[0].body.repositories).toHaveLength(30);
  await press(page.getByRole("table").getByRole("link", { name: "tax-tables" }));
  await expect(page.getByLabel("Contents of .sentinel.yml")).toBeVisible();
});

test("one of them says itself what it lacks", async ({ page }) => {
  await page.goto("/repositories/repo_acme_docs");
  await expect(page.getByText("There is no .sentinel.yml on main, so a push starts nothing.")).toBeVisible();
  await page.getByRole("link", { name: "Write its pipeline" }).click();
  await expect(page.getByLabel("Contents of .sentinel.yml")).toBeVisible();
});

test("a repository that never ran shows what GitHub ran for its commits, and stands no better for it", async ({ page }) => {
  await page.goto("/repositories/repo_acme_docs");
  const jobs = page.getByRole("region", { name: "On GitHub" });
  await expect(jobs.getByRole("listitem")).toHaveText([/^build \(macos-15\).*Not finished$/, /^build \(windows-2025\).*Failed3:04$/, /^build \(macos-15\).*Passed5:12$/, /^build \(macos-15\).*Not known$/]);
  await expect(jobs.getByRole("group").first()).toContainText("Sign the macOS build");
  await expect(jobs.getByRole("group").first()).toContainText("PR #31");
  await expect(jobs.getByRole("link", { name: "Pull request #31 on GitHub" })).toHaveAttribute("href", /^https:\/\/github\.com\/acme\/docs\/pull\/31$/);
  await expect(page.getByText("There is no .sentinel.yml on main, so a push starts nothing.")).toBeVisible();
  // The passed job is GitHub's, and says nothing outside of its block.
  await expect(page.getByText("Passed")).toHaveCount(1);
  await page.goto("/repositories/repo_acme_shop");
  await expect(page.locator("[data-run]").first()).toBeVisible();
  await expect(jobs).toHaveCount(0);
});

test("a server is added", async ({ page }) => {
  const { press, presses } = counted();
  await press(side(page, "Workers"), page.getByRole("link", { name: "Add a worker" }), page.getByRole("group", { name: /use the network/ }).getByRole("radio", { name: /^Yes/ }), button(page, "Create command"));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Run this command on the machine");
  expect(presses()).toBe(4);
});

test("a server is found under the name its owner has for it", async ({ page }) => {
  await jumpTo(page, "server");
  await expect(page.getByRole("dialog").getByRole("option", { name: /^Workers/ })).toBeVisible();
});

test("one organization gets a share", async ({ page }) => {
  const { press, presses } = counted();
  await press(side(page, "Platform"), page.getByRole("link", { name: "Pools" }), button(page, /^Change who may use/), button(page, "Divide into shares"), page.getByRole("form", { name: "Shares of default" }).getByRole("button", { name: "Divide" }));
  await expect(page.getByRole("list", { name: "Organizations that may use default" })).toContainText("2 cores, 10 GiB, 66 GiB disk");
  expect(presses()).toBe(5);
});

test("a secret for one repository", async ({ page }) => {
  const { press, presses } = counted();
  await press(repository(page, "shop"), link(page, "Settings"), link(page, "Secrets"), button(page, "Add a secret"));
  const dialog = page.getByRole("dialog", { name: "Add a secret to shop" });
  await dialog.getByLabel("Name").fill("SENTRY_KEY");
  await dialog.getByLabel("Value").fill("not a real one");
  await press(dialog.getByRole("button", { name: "Add secret" }));
  await expect(page.getByRole("row", { name: /SENTRY_KEY/ })).toContainText("every job that names it");
  expect(presses()).toBe(5);
});

test("a secret for a whole organization", async ({ page }) => {
  const { press, presses } = counted();
  await press(side(page, "Settings"), link(page, /^acme/), page.getByRole("link", { name: "Secrets", exact: true }), button(page, "Add a secret"));
  const adding = page.getByRole("dialog", { name: "Add a secret to acme" });
  await adding.getByLabel("Name").fill("SENTRY_KEY");
  await adding.getByLabel("Value").fill("not a real one");
  await press(adding.getByRole("button", { name: "Add secret" }), page.getByRole("radio", { name: /^All repositories, new ones too/ }), page.getByRole("button", { name: "Give it to all" }));
  await expect(page.getByText("Every repository of acme gets SENTRY_KEY, new ones too.")).toBeVisible();
  expect(presses()).toBe(7);
});

test("a coworker who sees one organization", async ({ page }) => {
  const { press, presses } = counted();
  await press(side(page, "Settings"), link(page, /^northwind/), page.getByRole("link", { name: "Members", exact: true }), button(page, "Add people"));
  const adding = page.getByRole("dialog", { name: "Add people to northwind" });
  await adding.getByLabel("Email address or user ID").fill("sam@example.test");
  await press(adding.getByRole("radio", { name: /^All of them/ }), adding.getByRole("button", { name: "Add", exact: true }));
  await expect(page.getByRole("dialog")).toContainText("They see every repository there is when they join.");
  expect(presses(), "invited, with the repositories").toBe(6);
});

test("what uses the disk", async ({ page }) => {
  const { press, presses } = counted();
  await press(side(page, "Platform"), page.getByRole("link", { name: "Storage and backups" }));
  await expect(page.getByText(/TiB free/)).toBeVisible();
  await expect(page.getByRole("row", { name: /acme/ })).toContainText("GiB");
  expect(presses()).toBe(2);
});

test("a run of last week by its branch", async ({ page }) => {
  await jumpTo(page, "fix/invoice-rounding");
  await page.getByRole("dialog").getByRole("option", { name: /Round each line and not the sum/ }).first().click();
  await expect(page.locator("h1")).toHaveText("Round each line and not the sum");
  await page.goto("/");
  const { press, presses } = counted();
  await press(side(page, "Runs"));
  await page.getByPlaceholder("Branch, #number, commit").fill("fix/invoice-rounding");
  await page.keyboard.press("Enter");
  await press(link(page, "Round each line and not the sum"));
  await expect(page.locator("h1")).toHaveText("Round each line and not the sum");
  expect(presses()).toBe(2);
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

  test("whether my deployment is through", async ({ page }) => {
    const { press, presses } = counted();
    await press(button(page, /sidebar|menu/i), page.getByRole("dialog").getByRole("link", { name: / shop$/ }));
    await expect(page.locator("main li[data-run]").first()).toContainText("Show the delivery date in the cart");
    await press(link(page, "Show the delivery date in the cart"));
    await expect(page.locator("main").getByText("Passed", { exact: true }).first()).toBeVisible();
    expect(presses(), "to the run").toBe(3);
  });

  test("ninety repositories are searched without scrolling sideways", async ({ page }) => {
    await page.goto("/repositories");
    await page.getByLabel("Find a repository").fill("sdk");
    await expect(page.locator("main").getByRole("listitem").filter({ hasText: "sdk-" })).toHaveCount(3);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  });
});

test("ninety repositories: what fails first, one organization, a name", async ({ page }) => {
  await page.goto("/repositories");
  await expect(page.locator("main h2").first()).toHaveText(/^Failing\d+$/);
  const all = page.getByRole("navigation", { name: "Organization" }).getByRole("link", { name: /^All/ });
  await expect(all).toHaveText("All90");
  await page.getByRole("navigation", { name: "Organization" }).getByRole("link", { name: /^northwind/ }).click();
  await expect(page).toHaveURL("/repositories?org=northwind");
  await expect(page.getByRole("link", { name: /^Passed orders/ }).last()).toBeVisible();
  await expect(page.locator("main").getByRole("link", { name: /checkout-api/ })).toHaveCount(0);
  await page.getByLabel("Find a repository").fill("rout");
  await expect(page.locator("main").getByRole("listitem").filter({ hasText: "route-planner" })).toHaveCount(1);
  await expect(page).toHaveURL("/repositories?org=northwind&q=rout");
  await page.reload();
  await expect(page.getByLabel("Find a repository")).toHaveValue("rout");
});

test("a list longer than a page goes on, and the search finds what is not shown", async ({ page, fake }) => {
  await fake("ninety", { more: 151 });
  await page.goto("/repositories");
  const rows = page.getByRole("region", { name: "Repositories", exact: true }).getByRole("listitem").filter({ has: page.locator("a") });
  const rowsOf = (n: number) => expect(page.getByText(`${n} of 241`)).toBeVisible();
  await rowsOf(50);
  await page.getByRole("button", { name: "Show 100 more" }).click();
  await rowsOf(150);
  await page.getByRole("button", { name: "Show 91 more" }).click();
  await expect(rows.filter({ hasText: "acme/old-" })).toHaveCount(151);
  await expect(page.getByRole("button", { name: /^Show/ })).toHaveCount(0);
  await page.goto("/repositories");
  await page.getByLabel("Find a repository").fill("old-151");
  await expect(page.getByText("1 with “old-151” in the name")).toBeVisible();
});

test("rows that are not drawn yet are found, reached with the keyboard, and stand where they stood", async ({ page, fake }) => {
  await fake("ninety", { more: 151 });
  await page.goto("/repositories?show=241");
  const last = page.getByRole("link", { name: /old-151/ });
  await expect(last).toBeAttached();
  const height = () => page.evaluate(() => document.documentElement.scrollHeight);
  const before = await height();
  // As the browser's own search does it.
  expect(await page.evaluate(() => (window as unknown as { find: (text: string) => boolean }).find("old-77"))).toBe(true);
  await expect(page.getByRole("link", { name: /old-77\b/ })).toBeInViewport();
  await page.evaluate(() => scrollTo(0, document.documentElement.scrollHeight));
  await expect(last).toBeInViewport();
  expect(await height(), "a row is as high before it is drawn").toBe(before);
  await page.evaluate(() => scrollTo(0, 0));
  await page.getByRole("link", { name: /old-90\b/ }).focus();
  await expect(page.getByRole("link", { name: /old-90\b/ })).toBeInViewport();
  await page.keyboard.press("Tab");
  await expect(page.locator(":focus")).toBeInViewport();
  const from = await page.evaluate(() => scrollY);
  expect(from).toBeGreaterThan(1000);
  await page.locator(":focus").press("Enter");
  await expect(page).toHaveURL(/\/repositories\/repo_/);
  await page.goBack();
  await expect.poll(() => page.evaluate(() => scrollY)).toBe(from);
});

test("a coworker learns of one organization only", async ({ page, fake }) => {
  await fake("ninety", { as: "reader" });
  for (const path of ["/", "/repositories", "/runs", "/queue", "/workers", "/organizations/northwind"]) {
    await page.goto(path);
    await expect(page.locator("h1").first()).toBeVisible();
    const text = await page.locator("body").innerText();
    expect(text, path).not.toMatch(/acme|dana|checkout-api|dotfiles/);
  }
  await page.goto("/repositories");
  await expect(page.getByRole("navigation", { name: "Organization" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Add/ }).or(page.getByRole("link", { name: /^Add/ }))).toHaveCount(0);
});
