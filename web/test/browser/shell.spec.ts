import AxeBuilder from "@axe-core/playwright";
import { FAILED, jobId, runId } from "../fake/data.ts";
import { expect, listening, test } from "./base.ts";


test("the sidebar leads to the runs of a repository, and counts only what somebody has to do", async ({ page }) => {
  await page.goto("/runs");
  const bar = page.getByRole("complementary", { name: "Sidebar" });
  await expect(bar.getByRole("link", { name: "Runs", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(bar.getByRole("link", { name: /^Queue \d+ that will not start by themselves$/ })).toBeVisible();
  await expect(bar.getByRole("list", { name: "Repositories" }).getByRole("link", { name: /storefront-web/ })).toBeVisible();
  await bar.getByRole("link", { name: /storefront-web/ }).click();
  await expect(page).toHaveURL("/repositories/repo_web");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("storefront-web");
  await expect(bar.getByRole("link", { name: /storefront-web/ })).toHaveAttribute("aria-current", "page");
});

test("the frame stands although the sidebar's reads fail", async ({ page, fake }) => {
  await fake("break", { match: "/repositories/summary", times: 99 });
  await fake("break", { match: "/api/v1/workers", times: 99 });
  await page.goto("/runs");
  await expect(page.locator("main li[data-run]").first()).toBeVisible();
  await expect(page.getByRole("list", { name: "Repositories" }).getByRole("link")).toHaveText(["All repositories"]);
});

test("the page is drawn before its script runs", async ({ page }) => {
  await page.clock.install();
  await page.clock.pauseAt(Date.now() + 60_000);
  await page.goto("/runs");
  await expect(page.locator("main li[data-run]").first()).toBeVisible();
  // No frame begins and no timer ends here until the clock goes on, and React needs neither to start.
  await page.waitForLoadState("load");
  const started = () => page.evaluate(() => Object.keys(document.querySelector('[aria-keyshortcuts="["]') ?? {}).some((key) => key.startsWith("__react")));
  await new Promise((resolve) => setTimeout(resolve, 500));
  expect(await started()).toBe(false);
  await page.clock.resume();
  await listening(page);
});

test("what a press opens for the first time waits for its script and for nothing else", async ({ page }) => {
  await page.clock.install();
  await page.goto("/runs");
  await listening(page);
  // From here on no timer ends, so what React holds back for 300 ms never comes.
  await page.clock.pauseAt(Date.now() + 60_000);
  await page.keyboard.press("ControlOrMeta+k");
  await expect(page.getByRole("dialog", { name: "Jump to" })).toBeVisible();
});

test("the browser takes over what the server sent instead of drawing it again", async ({ page }) => {
  test.setTimeout(60_000);
  await page.addInitScript(() => {
    // Drawn again, a list stands in the page while its streamed copy still waits, hidden, to be put there.
    new MutationObserver(() => {
      const drawn = document.querySelector("main ul")?.textContent;
      if (drawn && [...document.querySelectorAll('div[hidden][id^="S:"] ul')].some((sent) => sent.textContent === drawn)) document.documentElement.dataset.twice = "";
    }).observe(document, { childList: true, subtree: true });
  });
  for (const address of ["/", "/queue", "/runs"]) {
    for (let i = 0; i < 8; i++) {
      await page.goto(address);
      await page.waitForTimeout(400);
      expect(await page.evaluate(() => "twice" in document.documentElement.dataset), address).toBe(false);
    }
  }
});

test("on a phone the bar begins with a name and shows the page's own whole", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto(`/runs/${FAILED}`);
  const way = page.getByRole("navigation", { name: "Breadcrumb" });
  await expect(way.locator("li:visible").first()).toContainText("app");
  const last = way.locator("[aria-current] > *");
  await expect(last).toBeVisible();
  expect(await last.evaluate((name) => name.scrollWidth <= name.clientWidth)).toBe(true);
});

test("the sidebar folds, and stays so from the first byte", async ({ page }) => {
  await page.goto("/runs");
  await listening(page);
  const bar = page.getByRole("complementary", { name: "Sidebar" });
  // They come after the frame, and what is below them then moves.
  await expect(bar.getByRole("link", { name: /storefront-web/ })).toBeVisible();
  await page.keyboard.press("[");
  await expect.poll(async () => (await bar.boundingBox())!.width).toBe(48);
  expect(await (await page.request.get("/runs")).text()).toContain('data-sidebar="collapsed"');
  // Its places keep their names, and show them when asked.
  const queue = bar.getByRole("link", { name: /^Queue/ });
  await queue.hover();
  await expect(page.locator('[data-slot="tooltip-content"]')).toHaveText("Queue");
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  await expect.poll(async () => (await bar.boundingBox())!.width).toBe(232);
});

test("one organization can be chosen, and the pages follow", async ({ page }) => {
  await page.goto("/runs");
  await listening(page);
  await expect(page.locator("main li[data-run]").filter({ hasText: "dotfiles" }).first()).toBeVisible();
  const scope = page.getByRole("button", { name: /organizations?, choose|choose an organization/ });
  await scope.click();
  await page.getByRole("menuitemradio", { name: "acme" }).click();
  await expect(scope).toHaveText(/^acme/);
  await expect(page.locator("main li[data-run]").filter({ hasText: "dotfiles" })).toHaveCount(0);
  await expect(page.getByRole("complementary", { name: "Sidebar" }).getByRole("link", { name: "Settings" })).toHaveAttribute("href", "/organizations/acme");
});

test("a browser starts with one organization, and names the others only in the open menu", async ({ page, context }) => {
  await context.clearCookies({ name: "sentinel-scope" });
  await page.goto("/");
  const bar = page.getByRole("complementary", { name: "Sidebar" });
  const scope = bar.getByRole("button", { name: "dana choose an organization" });
  await expect(scope).toBeVisible();
  await expect(bar.getByRole("link", { name: /dotfiles/ })).toBeVisible();
  await expect(page.locator("body")).not.toHaveText(/acme|storefront/, { useInnerText: true });
  await expect(page).not.toHaveTitle(/acme/);
  await listening(page);
  await scope.click();
  await page.getByRole("menuitemradio", { name: "acme" }).click();
  await expect(bar.getByRole("link", { name: /storefront-web/ })).toBeVisible();
  // It is remembered, and so is the choice of all.
  await page.goto("/runs");
  await bar.getByRole("button", { name: "acme choose an organization" }).click();
  await page.getByRole("menuitemradio", { name: "All organizations" }).click();
  await expect(bar.getByRole("button", { name: "All organizations, choose one" })).toBeVisible();
  await page.reload();
  await expect(bar.getByRole("button", { name: "All organizations, choose one" })).toBeVisible();
});

test("the cores in use on the overview are the reader's own, except for a platform administrator", async ({ page, fake }) => {
  await page.goto("/");
  await expect(page.getByRole("region", { name: "Workers" })).toContainText(/Your jobs use \d+ of \d+ cores/);
  await fake("office", { admin: true, platform: true });
  await page.reload();
  await expect(page.getByRole("region", { name: "Workers" })).toContainText(/\d+ of \d+ cores are busy/);
});

test("Ctrl K jumps to runs, places and what the controller finds", async ({ page, fake }) => {
  await page.goto("/runs");
  await listening(page);
  await page.keyboard.press("Control+k");
  const palette = page.getByRole("dialog", { name: "Jump to" });
  const field = palette.getByRole("combobox", { name: "Jump to" });
  await expect(field).toBeFocused();
  // The newest failure of the reader is what Enter opens.
  await expect(palette.getByRole("group", { name: "Needs you" })).toBeVisible();
  await expect(palette.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
  await field.fill("invitat");
  await expect(palette.getByRole("option")).toHaveText(["Invitations", "Invitations"]);
  await field.fill("no such thing");
  await expect(palette.getByText("Nothing matches “no such thing”. Try a branch, a #number or a commit.")).toBeVisible();
  // The run that has the number, then the pull request, each under its name; the first is what Enter opens.
  await field.fill("#898");
  await expect(palette.getByRole("group", { name: "Run #898" }).getByRole("option")).toHaveCount(1);
  await expect(palette.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
  await field.fill("app#128");
  await expect(palette.getByRole("group", { name: "Pull request #128" }).getByRole("option")).toHaveCount(2);
  await expect(palette.getByRole("group", { name: /^Run/ })).toHaveCount(0);
  await field.fill(`https://ci.example.test/runs/${runId(40)}/jobs/${jobId(1)}#24`);
  await expect(palette.getByRole("option")).toHaveCount(1);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(`/runs/${runId(40)}`);
  await page.goto("/runs");
  await listening(page);
  await page.keyboard.press("Control+k");
  await field.fill("storefront");
  await palette.getByRole("group", { name: "Repositories" }).getByRole("option").click();
  await expect(page).toHaveURL("/repositories/repo_web");
  await expect(palette).toBeHidden();

  await fake("me", { super_admin: false });
  await page.keyboard.press("Control+k");
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  // Also with something in the field, which the list would empty first.
  await page.keyboard.press("Control+k");
  await expect(field).toBeFocused();
  await page.keyboard.type("invoice");
  await expect(field).toHaveValue("invoice");
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
});

test("keys go to places outside fields, and can be turned off", async ({ page }) => {
  await page.goto("/runs");
  await listening(page);
  await page.waitForFunction(() => Object.keys(document.querySelector("li[data-run]") ?? {}).some((key) => key.startsWith("__react")));
  const field = page.getByRole("searchbox", { name: "Search runs" });
  await page.keyboard.press("/");
  await expect(field).toBeFocused();
  await page.keyboard.type("?/g q");
  await expect(field).toHaveValue("?/g q");
  // First the text goes, then the reader leaves the field.
  await page.keyboard.press("Escape");
  await expect(field).toHaveValue("");
  await page.keyboard.press("Escape");
  await expect(field).not.toBeFocused();

  await page.keyboard.press("?");
  const help = page.getByRole("dialog", { name: "Keyboard shortcuts" });
  await expect(help.getByText("Search runs")).toBeVisible();
  await help.getByRole("switch", { name: "Use single-key shortcuts" }).uncheck();
  await page.keyboard.press("Escape");
  await expect(help).toBeHidden();
  await page.keyboard.press("?");
  await expect(help).toBeHidden();
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("dialog", { name: "Jump to" })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.evaluate(() => localStorage.clear());
  await page.reload();
  await listening(page);
  await page.keyboard.press("g");
  await page.keyboard.press("q");
  await expect(page).toHaveURL("/queue");
});

test("on a narrow window the menu holds focus and gives it back", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto("/runs");
  const opener = page.getByRole("button", { name: "Menu", exact: true });
  await expect(async () => {
    await opener.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("dialog", { name: "Menu" })).toBeVisible({ timeout: 500 });
  }).toPass();
  const menu = page.getByRole("dialog", { name: "Menu" });
  await expect(menu.getByRole("link", { name: /^Runs/ })).toBeVisible();
  for (let i = 0; i < 20; i++) {
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement === document.body || document.activeElement?.closest('[role="dialog"]') !== null)).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(opener).toBeFocused();
  await opener.click();
  await menu.getByRole("link", { name: /^Queue/ }).click();
  await expect(page).toHaveURL("/queue");
  await expect(menu).toBeHidden();
});

test("a menu opens from the keyboard, gives focus back, and closes on a second press", async ({ page }) => {
  await page.goto("/runs");
  await listening(page);
  const opener = page.getByRole("button", { name: "dana account menu" });
  await opener.focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitem", { name: "Account" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toBeHidden();
  await expect(opener).toBeFocused();
  await opener.click();
  await expect(page.getByRole("menu")).toBeVisible();
  const box = (await opener.boundingBox())!;
  await page.mouse.click(box.x + 20, box.y + 10);
  await expect(page.getByRole("menu")).toBeHidden();
});

test("what lies over the page passes the accessibility rules", async ({ page }) => {
  test.setTimeout(60_000);
  await page.goto("/runs");
  await listening(page);
  const check = async (name: string, inside: string) => {
    // Colours are read as they are painted, so not while it fades in.
    await page.waitForTimeout(300);
    const { violations } = await new AxeBuilder({ page }).include(inside).analyze();
    expect(violations.map(({ id, nodes }) => `${name}: ${id}: ${nodes[0]!.html.slice(0, 200)}`)).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(page.locator(inside)).toBeHidden();
  };
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("option").first()).toBeVisible();
  await check("palette", '[role="dialog"]');
  await page.keyboard.press("?");
  await expect(page.getByRole("dialog")).toBeVisible();
  await check("keys", '[role="dialog"]');
  for (const name of ["dana account menu", "All organizations, choose one"]) {
    await page.getByRole("button", { name }).click();
    await expect(page.getByRole("menu")).toBeVisible();
    await check(name, '[role="menu"]');
  }
  await page.getByRole("button", { name: "Repository", exact: true }).click();
  await expect(page.getByRole("option").first()).toBeVisible();
  await check("repositories", '[role="dialog"]');
});
