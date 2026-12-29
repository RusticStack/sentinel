import { INVITATION } from "../fake/account.ts";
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
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Retry deliveries");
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
    await expect(page).toHaveURL(`${baseURL}/`);
    await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeVisible();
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
  await page.goto("/runs");
  await fake("break", { match: "/logout", status: 503 });
  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByText("You are still signed in.")).toBeVisible();
  await expect(page).toHaveURL("/runs");

  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await expect(page.getByText("You are signed out.")).toBeVisible();
});

test("signing out leaves no organization's name in the browser", async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: "sentinel-scope", value: "acme", url: baseURL! }]);
  await page.goto("/runs");
  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await expect.poll(async () => JSON.stringify(await context.storageState())).not.toContain("acme");
});

test("a session that ended leaves no organization's name in the browser", async ({ page, context, baseURL, fake }) => {
  await context.addCookies([{ name: "sentinel-scope", value: "acme", url: baseURL! }]);
  await page.goto("/runs");
  await fake("session", { signedIn: false });
  await page.goto("/runs");
  await expect(page).toHaveURL(/\/login/);
  await expect.poll(async () => JSON.stringify(await context.storageState())).not.toContain("acme");
});

test("changing the account for an invitation leaves no organization's name in the browser", async ({ page, context, baseURL }) => {
  await context.addCookies([{ name: "sentinel-scope", value: "acme", url: baseURL! }, { name: "sentinel-sign-in", value: "acme", url: baseURL! }]);
  await page.goto(`/invitations/accept#token=${INVITATION}`);
  await page.getByRole("button", { name: "Use another account" }).click();
  await expect(page.getByText("Create an account with the address")).toBeVisible();
  await expect.poll(async () => JSON.stringify(await context.storageState())).not.toContain("acme");
});

test("an organization's sign-in address offers its own App, and a name looks like nothing", async ({ page, context, fake }) => {
  const { OWN, SIGN_IN_CODE } = await import("../fake/account.ts");
  await fake("account", { own: { acme: OWN }, github: "nowhere" });
  await context.clearCookies();
  await page.goto(`/login?organization=${SIGN_IN_CODE}`);
  await expect(page.getByRole("link", { name: /GitHub/ })).toHaveAttribute("href", `/auth/github/start?organization=${SIGN_IN_CODE}`);
  const shown = async (text: string) => {
    await page.goto(`/login?organization=${text}`);
    await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: /GitHub/ })).toHaveCount(0);
    return page.locator("main").innerText();
  };
  const nobody = await shown("0".repeat(32));
  // Who comes to the general page by a link of a check has no other way to learn that there is one of their own.
  expect(nobody).toContain("It has a sign-in address of its own.");
  expect(await shown("acme")).toBe(nobody);
  expect(await shown("nobody-has-this")).toBe(nobody);
});

test("the sign-in page of a link offers the way this browser was signed in last", async ({ page, context, fake }) => {
  const { OWN, SIGN_IN_CODE } = await import("../fake/account.ts");
  await fake("account", { own: { acme: OWN }, github: "nowhere" });
  await fake("session", { signedIn: false });
  await context.clearCookies();
  const link = `/runs/${FAILED}`;
  const github = page.getByRole("link", { name: /GitHub/ });

  // Only looking at an organization's address, or giving up on the way, leaves nothing to offer.
  await page.goto(`/login?organization=${SIGN_IN_CODE}`);
  await github.click();
  await expect(page.getByRole("link", { name: "Approve" })).toBeVisible();
  await page.goto(link);
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
  await expect(github).toHaveCount(0);

  await page.goto(`/login?organization=${SIGN_IN_CODE}`);
  await github.click();
  await page.getByRole("link", { name: "Approve" }).click();
  await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeVisible();
  const kept = (await context.cookies()).find(({ name }) => name === "sentinel-sign-in");
  expect(kept!.expires - Date.now() / 1000).toBeGreaterThan(29 * 86_400);
  expect(kept!.expires - Date.now() / 1000).toBeLessThan(31 * 86_400);
  // The session runs out.
  await fake("session", { signedIn: false });
  await page.goto(link);
  await expect(github).toHaveText("Sign in with GitHub, as last time");
  await expect(github).toHaveAttribute("href", `/auth/github/start?organization=${SIGN_IN_CODE}`);
  await github.click();
  await page.getByRole("link", { name: "Approve" }).click();
  await expect(page).toHaveURL(new RegExp(`${link}$`));

  // Signing out forgets the organization.
  await page.goto("/runs");
  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByText("You are signed out.")).toBeVisible();
  await expect(github).toHaveCount(0);
  expect(JSON.stringify(await context.storageState())).not.toContain(SIGN_IN_CODE);
  await page.goto(link);
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
  await expect(github).toHaveCount(0);

  await page.goto(`/login?organization=${SIGN_IN_CODE}`);
  await github.click();
  await page.getByRole("link", { name: "Approve" }).click();
  await expect(page.getByRole("complementary", { name: "Sidebar" })).toBeVisible();
  // Renewed since: the old address leads nowhere.
  await fake("account", { own: {}, github: "nowhere" });
  await fake("session", { signedIn: false });
  await page.goto(link);
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
  await expect(github).toHaveCount(0);
});

test("a sign-in in another tab does not break the changes of this one", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}`);
  await page.getByRole("navigation", { name: "Jobs of this run" }).getByRole("link", { name: /^\D*test/ }).click();
  const cancel = async (opener: string, action: string) => {
    await expect(async () => {
      await page.getByRole("button", { name: opener }).click({ timeout: 500 });
      await expect(page.getByRole("alertdialog")).toBeVisible({ timeout: 500 });
    }).toPass();
    await page.getByRole("alertdialog").getByRole("button", { name: action }).click();
    await expect(page.getByRole("alertdialog")).toBeHidden();
  };
  await cancel("Cancel job", "Cancel job");
  await fake("session", { csrf: "another-secret" });
  await cancel("Cancel run", "Cancel run");
  await expect(page.getByRole("button", { name: "Canceling…" }).first()).toBeDisabled();
});

test("the theme is chosen once and is there from the first byte", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitemradio", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  const again = await page.request.get("/runs");
  expect(await again.text()).toMatch(/<html[^>]*class="[^"]*\bdark\b/);
});
