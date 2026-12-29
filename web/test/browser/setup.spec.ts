import type { Page } from "@playwright/test";
import { CODE, PASSWORD, SETUP_TOKEN } from "../fake/account.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";

test.use({ signedIn: false });
test.beforeEach(async ({ fake }) => {
  await fake("session", { signedIn: false });
  await fake("account", { setup: { open: true, mail_configured: true } });
});

const h1 = (page: Page) => page.getByRole("heading", { level: 1 });
const next = (page: Page) => page.getByRole("button", { name: "Next" }).click();

async function token(page: Page) {
  await page.getByLabel("Setup token").fill(SETUP_TOKEN);
  await next(page);
  await expect(h1(page)).toHaveText("Create the administrator");
}

async function administrator(page: Page) {
  await page.getByLabel("Email address").fill("root@example.test");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await next(page);
}

test("a fresh deployment is set up from sign-in to a protected account", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  await next(page);
  await expect(page.getByLabel("Setup token")).toBeFocused();
  await expect(page.getByLabel("Setup token")).toHaveAccessibleDescription(/64 characters/);
  await token(page);
  await expect(h1(page)).toBeFocused();
  await administrator(page);
  await page.getByLabel(/Anyone, after your approval/).check();
  await next(page);
  await page.getByLabel("First organization").fill("Acme Inc");
  await next(page);
  await expect(page.getByLabel("First organization")).toHaveAccessibleDescription(/Use lowercase letters/);
  await page.getByLabel("First organization").fill("acme");
  await next(page);
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByText("Resend took the message.")).toBeVisible();
  await next(page);

  await expect(h1(page)).toHaveText("Check your answers");
  await expect(page.getByText("Anyone, after your approval")).toBeVisible();
  await page.getByRole("button", { name: "Change administrator" }).click();
  await page.getByLabel("Your name").fill("Robin");
  await page.getByRole("button", { name: "Back to the review" }).click();
  await expect(page.getByText("Robin, root@example.test")).toBeVisible();
  await page.getByRole("button", { name: "Create all of this" }).click();

  await expect(h1(page)).toHaveText("Protect your account");
  await page.getByRole("button", { name: "Set up an app" }).click();
  await page.getByLabel("Code from the app").fill(CODE);
  await page.getByRole("button", { name: "Turn it on" }).click();
  await page.getByRole("button", { name: "I have stored them" }).click();
  await expect(h1(page)).toHaveText("Sentinel is ready");
  expect((await page.context().cookies()).find(({ name }) => name === "sentinel-scope")?.value).toBe("acme");
  await page.getByRole("link", { name: "Connect GitHub" }).click();
  await expect(page).toHaveURL(/\/organizations\/\w+\/github$/);
  await expect(h1(page)).toHaveText("GitHub");
});

test("a reload keeps the answers and neither the token nor the password", async ({ page }) => {
  await page.goto("/setup");
  await token(page);
  await administrator(page);
  await next(page);
  await page.getByLabel("Name of this deployment").fill("Acme CI");
  await next(page);
  await expect(h1(page)).toHaveText("Send email");
  const stored = await page.evaluate(() => JSON.stringify(sessionStorage));
  expect(stored).toContain("root@example.test");
  expect(stored).not.toContain(PASSWORD);
  expect(stored).not.toContain(SETUP_TOKEN);

  await page.reload();
  await expect(page.getByText("Your answers are still here.")).toBeVisible();
  await token(page);
  await expect(page.getByLabel("Email address")).toHaveValue("root@example.test");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await next(page);
  await expect(h1(page)).toHaveText("Send email");
  await next(page);
  await expect(page.getByText("Acme CI")).toBeVisible();
});

test("a refusal at the end leads to the answer that caused it", async ({ page, fake }) => {
  await page.goto("/setup");
  await page.getByLabel("Setup token").fill("0".repeat(64));
  await next(page);
  await administrator(page);
  await next(page);
  await page.getByLabel("First organization").fill("taken");
  await next(page);
  await next(page);
  await page.getByRole("button", { name: "Create all of this" }).click();
  await expect(h1(page)).toHaveText("Show that this server is yours");
  await expect(page.getByLabel("Setup token")).toHaveAccessibleDescription(/did not accept this token/);

  await page.getByLabel("Setup token").fill(SETUP_TOKEN);
  await next(page);
  await expect(h1(page)).toHaveText("Check your answers");
  await page.getByRole("button", { name: "Create all of this" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "One of the names is taken" })).toBeVisible();

  await fake("account", { setup: { open: false, mail_configured: false } });
  await page.getByRole("button", { name: "Create all of this" }).click();
  await expect(h1(page)).toHaveText("Sentinel is set up already");
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
});

test("a test message that fails says why and stops nothing", async ({ page }) => {
  await page.goto("/setup");
  await token(page);
  await administrator(page);
  await next(page);
  await next(page);
  await page.getByLabel("Send a test to").fill("bad@example.test");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByText("422 validation_error")).toBeVisible();
  await next(page);
  await expect(h1(page)).toHaveText("Check your answers");
});

test("setup that is over, or cannot be read, offers no form", async ({ page, fake }) => {
  await fake("account", { setup: { open: false, mail_configured: false } });
  await page.goto("/setup");
  await expect(h1(page)).toHaveText("Sentinel is set up");
  await fake("break", { match: "/setup", times: 1 });
  await page.reload();
  await expect(page.getByText("Could not read whether setup is open.")).toBeVisible();
  await expect(page.getByRole("textbox")).toHaveCount(0);
});

for (const theme of ["light", "dark"] as const) {
  test(`every step passes the accessibility rules in the ${theme} theme`, async ({ page, fake }) => {
    test.setTimeout(90_000);
    await page.emulateMedia({ colorScheme: theme });
    const found: string[] = [];
    for (const width of [360, 1440]) {
      await fake("account", { setup: { open: true, mail_configured: width === 360 } });
      await fake("session", { signedIn: false });
      await page.context().clearCookies();
      await page.setViewportSize({ width, height: 900 });
      await page.goto("/setup");
      const see = async () => found.push(...(await audit(page, (await h1(page).textContent())!)));
      await see();
      await token(page);
      await see();
      await administrator(page);
      for (let i = 0; i < 3; i++) {
        await see();
        await next(page);
      }
      await see();
      await page.getByRole("button", { name: "Create all of this" }).click();
      await expect(h1(page)).toHaveText("Protect your account");
      await see();
      await page.getByRole("button", { name: "Not now" }).click();
      await see();
    }
    expect(found).toEqual([]);
  });
}
