import { CODE, PASSWORD } from "../fake/account.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";

const FRESH = "twelve unrelated otters";
const enrolled = { password: true, mfa: { enrolled: true, pending: false, recovery_codes_remaining: 3 }, identities: [], github_links: [{ organization: null }], organization: null };

test.beforeEach(({ page }) => page.goto("/account"));

test("the menu leads to the account", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitem", { name: "Account" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Account" })).toBeVisible();
  await expect(page.getByText("usr_1")).toBeVisible();
});

test("a wrong current password keeps the form, and a right one signs out everywhere", async ({ page }) => {
  const form = page.getByRole("region", { name: "Password" });
  await form.getByRole("button", { name: "Change password" }).click();
  await expect(form.getByLabel("Current password")).toBeFocused();
  await page.keyboard.press("Tab");
  await form.getByRole("button", { name: "Cancel" }).click();
  await expect(form.getByRole("button", { name: "Change password" })).toBeFocused();
  await page.keyboard.press("Enter");
  await form.getByLabel("Current password").fill("wrong");
  await form.getByLabel("New password").fill(FRESH);
  await form.getByRole("button", { name: "Change password" }).click();
  await expect(form.getByLabel("Current password")).toBeFocused();
  await expect(form.getByLabel("Current password")).toHaveAccessibleDescription(/not your current password/);
  await expect(form.getByLabel("New password")).toHaveValue(FRESH);
  await form.getByLabel("Current password").fill(PASSWORD);
  await form.getByRole("button", { name: "Change password" }).click();
  await expect(page).toHaveURL(/\/login/);
  await expect(page.getByText("Your password is changed")).toBeVisible();
});

test("a change that needs a proof asks once, and goes on when it is given", async ({ page, fake }) => {
  await fake("account", { security: enrolled });
  await page.reload();
  const form = page.getByRole("region", { name: "Password" });
  await form.getByRole("button", { name: "Change password" }).click();
  await form.getByLabel("Current password").fill(PASSWORD);
  await form.getByLabel("New password").fill(FRESH);
  await form.getByRole("button", { name: "Change password" }).click();

  const dialog = page.getByRole("dialog", { name: "Confirm that it is you" });
  const code = dialog.getByLabel("Code from your authenticator app");
  await expect(code).toBeFocused();
  await code.fill("000000");
  await page.keyboard.press("Enter");
  await expect(code).toHaveAccessibleDescription(/not accepted/);

  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(form.getByRole("alert")).toHaveText(/Nothing was changed/);
  await expect(form.getByLabel("New password")).toHaveValue(FRESH);

  await form.getByRole("button", { name: "Change password" }).click();
  await code.fill("123 456");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/login/);
});

test("a recovery code confirms as well, and the proof lasts", async ({ page, fake }) => {
  await fake("account", { security: enrolled });
  await page.reload();
  await expect(page.getByText("3 recovery codes left.")).toBeVisible();
  await page.getByRole("button", { name: "Replace the codes" }).click();
  await page.getByRole("button", { name: "Use a recovery code" }).click();
  await expect(page.getByLabel("Recovery code")).toBeFocused();
  await page.getByLabel("Recovery code").fill("K7WM0-9QXT0");
  await page.getByRole("button", { name: "Confirm", exact: true }).click();

  const codes = page.getByRole("region", { name: "Store your recovery codes" });
  await expect(codes.getByRole("listitem")).toHaveCount(10);
  await expect(codes.getByRole("heading")).toBeFocused();
  const download = page.waitForEvent("download");
  await codes.getByRole("button", { name: "Download" }).click();
  expect((await download).suggestedFilename()).toBe("sentinel-recovery-codes.txt");
  await codes.getByRole("button", { name: "I have stored them" }).click();
  await expect(codes).toBeHidden();
  await expect(page.getByText("10 recovery codes left.")).toBeVisible();

  await page.getByRole("button", { name: "Link a GitHub account" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("an authenticator app is set up with its key and a first code", async ({ page }) => {
  const section = page.getByRole("region", { name: "Authenticator app" });
  await section.getByRole("button", { name: "Set up an app" }).click();
  await expect(section.getByLabel("Your password")).toBeFocused();
  await section.getByLabel("Your password").fill("wrong");
  await section.getByRole("button", { name: "Set up an app" }).click();
  await expect(section.getByLabel("Your password")).toHaveAccessibleDescription(/not accepted/);
  await section.getByLabel("Your password").fill(PASSWORD);
  await section.getByRole("button", { name: "Set up an app" }).click();
  await expect(section.getByRole("img", { name: /QR code/ })).toBeVisible();
  await expect(section.getByText("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP")).toBeVisible();
  const code = section.getByLabel("Code from the app");
  await expect(code).toBeFocused();
  await code.fill("999999");
  await page.keyboard.press("Enter");
  await expect(code).toHaveAccessibleDescription(/not accepted/);
  await code.fill(CODE);
  await page.keyboard.press("Enter");
  const codes = page.getByRole("region", { name: "Store your recovery codes" });
  await codes.getByRole("button", { name: "I have stored them" }).click();
  await expect(section.getByText("10 recovery codes left.")).toBeVisible();
});

test("an account without a password signs in again to set up an app", async ({ page, fake }) => {
  await fake("account", { security: { ...enrolled, password: false, mfa: { enrolled: false, pending: true, recovery_codes_remaining: 0 } } });
  await page.reload();
  await expect(page.getByText("Your account has none. You sign in with GitHub.")).toBeVisible();
  await page.getByRole("button", { name: "Set up an app" }).click();
  await page.getByRole("button", { name: "Set up an app" }).click();
  await page.getByRole("button", { name: "Sign in again" }).click();
  await expect(page).toHaveURL(/\/login\?next=\/account$/);
});

test("somebody with neither password nor app is sent to set one up", async ({ page, fake }) => {
  await fake("account", { security: { ...enrolled, password: false, mfa: { enrolled: false, pending: false, recovery_codes_remaining: 0 } } });
  await page.reload();
  await page.getByRole("button", { name: "Link a GitHub account" }).click();
  await expect(page.getByRole("dialog").getByRole("link", { name: "Set up the app" })).toBeVisible();
});

test("a new address waits for its link, and the old one stays", async ({ page }) => {
  const section = page.getByRole("region", { name: "Email address" });
  await section.getByRole("button", { name: "Change address" }).click();
  await section.getByLabel("New address").fill("dana");
  await section.getByRole("button", { name: "Send the link" }).click();
  await expect(section.getByLabel("New address")).toHaveAccessibleDescription(/whole address/);
  await section.getByLabel("New address").fill("dana@new.test");
  await section.getByRole("button", { name: "Send the link" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(section.getByText("If dana@new.test can be used here")).toBeVisible();
  await expect(section.getByText("dana@example.test")).toBeVisible();
  await expect(section.getByLabel("New address")).toBeHidden();
});

test("an unconfirmed address can have its link again", async ({ page, fake }) => {
  await fake("me", { email_verified: false });
  await page.reload();
  await fake("break", { match: "/me/email/resend", status: 429, body: { code: "rate_limited", message: "x", details: { retry_after_ms: 60_000 } } });
  await page.getByRole("button", { name: "Send the link again" }).click();
  await expect(page.getByText("Too many attempts.")).toBeVisible();
  await page.getByRole("button", { name: "Send the link again" }).click();
  await expect(page.getByText("a link is on its way")).toBeVisible();
  await expect(page.getByText("Too many attempts.")).toBeHidden();
});

test("linking GitHub leaves with a proof, and the return says how it ended", async ({ page, context, fake, baseURL }) => {
  await page.route("https://github.com/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" }));
  await page.getByRole("button", { name: "Link a GitHub account" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await page.waitForURL("https://github.com/**");
  await page.goto("/");
  await expect(page).toHaveURL(/\/account\?github=linked$/);
  await expect(page.getByText("Your GitHub account was not linked")).toBeVisible();

  await fake("account", { security: { ...enrolled, identities: [{ provider: "github", organization: null, linked_ms: Date.now() }] } });
  await context.addCookies([{ name: "sentinel-return", value: encodeURIComponent("/account?github=linked"), url: baseURL! }]);
  await page.goto("/");
  await expect(page.getByText("Your GitHub account is linked.")).toBeVisible();
});

test("each App a GitHub account can be linked through is named", async ({ page, fake }) => {
  await fake("account", { security: { ...enrolled, github_links: [{ organization: null }, { organization: "acme" }] } });
  let asked: unknown;
  await page.route("**/identities/github/link", (route) => {
    asked = route.request().postDataJSON();
    return route.fulfill({ status: 503, json: { code: "unavailable", message: "GitHub does not answer" } });
  });
  await page.reload();
  await expect(page.getByRole("button", { name: "Link a GitHub account", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Link a GitHub account for acme" }).click();
  await expect.poll(() => asked).toEqual({ organization: "acme" });
});

test("a session through one organization's App says so and offers no change that it may not make", async ({ page, fake }) => {
  await fake("account", { security: { ...enrolled, github_links: [], organization: "acme" } });
  await page.reload();
  await expect(page.getByText("this session reaches only acme")).toBeVisible();
  await expect(page.getByText("Sign in with your password to change")).toBeVisible();
  await expect(page.getByRole("button", { name: /password|email|Link a GitHub/i })).toHaveCount(0);
});

test("an app is signed out after a word on what that ends", async ({ page }) => {
  const apps = page.getByRole("table", { name: "Apps" });
  await expect(apps.getByRole("row")).toHaveCount(3);
  await apps.getByRole("button", { name: "Sign out assistant.example" }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText("loses access at once");
  await dialog.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(apps.getByRole("row")).toHaveCount(2);
});

test("a browser is signed out, and this one leads to signing in", async ({ page }) => {
  const browsers = page.getByRole("table", { name: "Browsers" });
  await expect(browsers.getByRole("row", { name: /Firefox on Linux/ })).toContainText("this one");
  await browsers.getByRole("button", { name: "Sign out Safari on iPhone" }).click();
  await page.getByRole("alertdialog", { name: "Sign out Safari on iPhone?" }).getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(browsers.getByRole("row")).toHaveCount(3);
  await browsers.getByRole("button", { name: "Sign out Firefox on Linux" }).click();
  await page.getByRole("alertdialog", { name: "Sign out here?" }).getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page).toHaveURL(/\/login/);
});

test("a controller that lists no browsers is not taken for one that failed", async ({ page, fake }) => {
  await fake("break", { match: "/me/sessions", status: 404, times: 9, body: { code: "not_found", message: "not found" } });
  await page.goto("/account");
  await expect(page.getByText("Sentinel cannot show yet in which browsers you are signed in.")).toBeVisible();
});

test("what cannot be read is not shown as absent", async ({ page, fake }) => {
  await fake("break", { match: "/me/security", times: 1 });
  await fake("break", { match: "/grants", times: 1 });
  await page.reload();
  await expect(page.getByText("Could not read how your account is protected.")).toBeVisible();
  await expect(page.getByText("Could not read the apps that act as you.")).toBeVisible();
  await expect(page.getByText("No app is signed in as you.")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Email address" }).getByText("dana@example.test")).toBeVisible();
  await page.locator("#main").getByRole("button", { name: "Try again" }).first().click();
  await expect(page.getByRole("region", { name: "Password" })).toBeVisible();
});

for (const theme of ["light", "dark"] as const) {
  test(`the account passes the accessibility rules in the ${theme} theme`, async ({ page, fake }) => {
    test.setTimeout(90_000);
    await page.emulateMedia({ colorScheme: theme });
    const found: string[] = [];
    for (const width of [360, 1440]) {
      await fake("reset");
      await page.setViewportSize({ width, height: 900 });
      await page.goto("/account");
      await page.getByRole("button", { name: "Change password" }).click();
      await page.getByRole("button", { name: "Change password" }).click();
      found.push(...(await audit(page, "account with errors")));
      await page.getByRole("button", { name: "Set up an app" }).click();
      await page.getByLabel("Your password").fill(PASSWORD);
      await page.getByRole("button", { name: "Set up an app" }).click();
      await expect(page.getByLabel("Code from the app")).toBeVisible();
      found.push(...(await audit(page, "key")));
      await page.getByLabel("Code from the app").fill(CODE);
      await page.getByRole("button", { name: "Turn it on" }).click();
      await expect(page.getByRole("region", { name: "Store your recovery codes" })).toBeVisible();
      found.push(...(await audit(page, "recovery codes")));
      await fake("me", { stepped_up: false });
      await page.reload();
      await page.getByRole("button", { name: "Replace the codes" }).click();
      await expect(page.getByLabel("Code from your authenticator app")).toBeVisible();
      found.push(...(await audit(page, "step-up")));
    }
    expect(found).toEqual([]);
  });
}
