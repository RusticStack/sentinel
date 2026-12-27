import { FAILED, LIVE } from "../fake/data.ts";
import { expect, test } from "./base.ts";

test.describe("signed out", () => {
  test.use({ signedIn: false });
  test.beforeEach(({ fake }) => fake("session", { signedIn: false }));

  test("a page asks for sign-in first and comes back afterwards", async ({ page }) => {
    await page.goto(`/runs/${FAILED}?from=mail`);
    await expect(page).toHaveURL(/\/login\?next=/);
    await page.getByLabel("User name").fill("dana");
    await page.getByLabel("Password").fill("correct horse");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Failed after");
    await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}\\?from=mail$`));
  });

  test("a refused sign-in says why and keeps the name", async ({ page, fake }) => {
    await page.goto("/login");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    const name = page.getByLabel("User name");
    await expect(name).toBeFocused();
    await expect(name).toHaveAttribute("aria-invalid", "true");
    await expect(name).toHaveAccessibleDescription("Enter your user name or email address.");

    await name.fill("dana");
    await page.getByLabel("Password").fill("wrong");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("alert").filter({ hasText: "do not match" })).toBeVisible();
    await expect(name).toHaveValue("dana");

    await fake("break", { match: "/login", status: 429, body: { code: "rate_limited", message: "slow down" } });
    await page.keyboard.press("Enter");
    await expect(page.getByRole("alert").filter({ hasText: "Too many attempts" })).toBeVisible();
  });

  test("the way back never leaves this site", async ({ page, baseURL }) => {
    await page.goto("/login?next=//evil.test/x");
    await page.getByLabel("User name").fill("dana");
    await page.getByLabel("Password").fill("correct horse");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Runs", level: 1 })).toBeVisible();
    expect(new URL(page.url()).origin).toBe(baseURL);
  });
});

test("coming back from GitHub goes on to the page that was wanted, once", async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: "sentinel-return", value: encodeURIComponent(`/runs/${FAILED}`), url: baseURL! }]);
  await page.goto("/");
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Runs", level: 1 })).toBeVisible();
});

test("a sign-out that failed does not look like one that worked", async ({ page, fake }) => {
  await page.goto("/");
  await fake("break", { match: "/logout", status: 503 });
  await page.getByRole("button", { name: "dana" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("You are still signed in.")).toBeVisible();
  await expect(page).toHaveURL("/");

  await page.getByRole("button", { name: "dana" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await expect(page.getByText("You are signed out.")).toBeVisible();
});

test("a sign-in in another tab does not break the changes of this one", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  const cancel = async (name: string) => {
    await page.getByRole("button", { name }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Cancel job" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
  };
  await expect(page.getByRole("heading", { name: "Caches" })).toBeVisible();
  await cancel("Cancel test");
  await fake("session", { csrf: "another-secret" });
  await cancel("Cancel build");
  await expect(page.getByRole("button", { name: "Cancel build" })).toBeDisabled();
});

test("the theme is chosen once and is there from the first byte", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "dana" }).click();
  await page.getByText("Dark", { exact: true }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  const again = await page.request.get("/");
  expect(await again.text()).toMatch(/<html[^>]*class="[^"]*\bdark\b/);
});

test("on a narrow screen the menu holds focus and gives it back", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto("/");
  const opener = page.getByRole("button", { name: "Menu" });
  await opener.focus();
  await page.keyboard.press("Enter");
  const menu = page.getByRole("dialog", { name: "Menu" });
  await expect(menu.getByRole("link", { name: "Runs" })).toBeVisible();
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press("Tab");
    const outside = await page.evaluate(() => {
      const at = document.activeElement;
      return at !== document.body && !at?.closest("dialog");
    });
    expect(outside).toBe(false);
  }
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(opener).toBeFocused();
});
