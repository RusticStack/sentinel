import type { Page } from "@playwright/test";
import { INVITATION, OWN, PASSWORD, SIGN_IN_CODE, VERIFICATION } from "../fake/account.ts";
import { FAILED } from "../fake/data.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";

const h1 = (page: Page) => page.getByRole("heading", { level: 1 });
const press = (page: Page, name: string) => page.getByRole("button", { name, exact: true }).click();

test.describe("signed out", () => {
  test.use({ signedIn: false });
  test.beforeEach(({ fake }) => fake("session", { signedIn: false }));

  test("signing up asks to confirm the address", async ({ page }) => {
    await page.goto("/login");
    await page.getByRole("link", { name: "Create an account" }).click();
    await expect(h1(page)).toHaveText("Create an account");
    await page.getByLabel("Email address").fill("sam@example.test");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await press(page, "Create account");
    await expect(h1(page)).toHaveText("Confirm your address");
    await expect(h1(page)).toBeFocused();
    await expect(page.getByText("sam@example.test")).toBeVisible();
    await expect(page).toHaveTitle("Confirm your address | Sentinel");
  });

  test("a sign-up form says what to change and keeps the rest", async ({ page, fake }) => {
    await page.goto("/register");
    await page.getByLabel("Your name").fill("Sam");
    await page.getByLabel("Password", { exact: true }).fill("short");
    await page.keyboard.press("Enter");
    const email = page.getByLabel("Email address");
    await expect(email).toBeFocused();
    await expect(email).toHaveAccessibleDescription("Enter an email address.");
    await expect(page.getByLabel("Password", { exact: true })).toHaveAccessibleDescription(/Use at least 12 characters/);
    await expect(page.getByLabel("Your name")).toHaveValue("Sam");

    await email.fill("sam@example.test");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    for (const [registration, words] of [["closed", "takes no new accounts"], ["invite-only", "need an invitation"]] as const) {
      await fake("account", { registration });
      await press(page, "Create account");
      await expect(page.getByRole("alert").filter({ hasText: words })).toBeVisible();
      await expect(page.getByLabel("Password", { exact: true })).toHaveValue(PASSWORD);
    }
    await fake("break", { match: "/register", status: 429, body: { code: "rate_limited", message: "slow", details: { retry_after_ms: 60_000 } } });
    await press(page, "Create account");
    await expect(page.getByText("Try again in 60 seconds.")).toBeVisible();
  });

  test("where no email is sent, a new account learns who has the link", async ({ page, fake }) => {
    await fake("account", { delivery: "operator" });
    await page.goto("/register");
    await page.getByLabel("Email address").fill("sam@example.test");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await press(page, "Create account");
    await expect(page.getByText("sentinel admin account email-link")).toBeVisible();
  });

  test("a new password can be looked at", async ({ page }) => {
    await page.goto("/register");
    const password = page.getByLabel("Password", { exact: true });
    await password.fill("twelve unrelated otters");
    await expect(password).toHaveAttribute("type", "password");
    await page.getByRole("button", { name: "Show what is typed" }).click();
    await expect(password).toHaveAttribute("type", "text");
    await expect(password).toHaveValue("twelve unrelated otters");
    await expect(page.getByText(/^Good|^Strong/)).toBeVisible();
  });

  test("confirming an address takes the account's password, not only the mailbox", async ({ page, fake }) => {
    await page.goto(`/verify-email#token=${VERIFICATION}`);
    await expect(page.getByLabel("Password")).toBeVisible();
    expect(page.url()).not.toContain("token");
    await page.getByLabel("Password").fill("not the password");
    await press(page, "Confirm my address");
    await expect(page.getByLabel("Password")).toHaveAccessibleDescription(/The link still works/);
    await page.getByLabel("Password").fill(PASSWORD);
    await press(page, "Confirm my address");
    await expect(h1(page)).toHaveText("Your address is confirmed");
    await page.getByRole("link", { name: "Sign in" }).first().click();
    await expect(page.getByRole("status").filter({ hasText: "Your address is confirmed" })).toBeVisible();
    const verified = ((await fake("seen")) as string[]).filter((each) => each.includes("/email/verify"));
    expect(verified).toHaveLength(2);
  });

  test("a used confirmation link leads to a new one", async ({ page, fake }) => {
    await fake("account", { verification: null });
    await page.goto(`/verify-email#token=${VERIFICATION}`);
    await page.getByLabel("Password").fill(PASSWORD);
    await press(page, "Confirm my address");
    await expect(h1(page)).toHaveText("This link cannot be used");
    await press(page, "Send a new link");
    await expect(page.getByLabel("Email address")).toBeFocused();
    await page.getByLabel("Email address").fill("sam@example.test");
    await page.getByLabel("Password").fill(PASSWORD);
    await press(page, "Send a new link");
    await expect(page.getByText("If sam@example.test can be used here")).toBeVisible();
  });

  test("a new person joins with an invitation", async ({ page, fake }) => {
    await fake("account", { registration: "invite-only" });
    await page.goto(`/invitations/accept#token=${INVITATION}`);
    await page.getByLabel("Email address").fill("sam@example.test");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    expect(page.url()).not.toContain("sntl_");
    await press(page, "Create account");
    await expect(h1(page)).toHaveText("Confirm your address to join");
  });

  test("somebody with an account signs in on the way and does not lose the invitation", async ({ page }) => {
    await page.goto(`/invitations/accept#token=${INVITATION}`);
    await press(page, "I already have an account");
    await page.getByLabel("User name").fill("dana");
    await page.getByLabel("Password").fill(PASSWORD);
    await press(page, "Sign in");
    await press(page, "Accept the invitation");
    await expect(h1(page)).toHaveText("You joined acme");
    expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  });

  test("an invitation survives signing in with GitHub", async ({ page }) => {
    await page.goto(`/invitations/accept#token=${INVITATION}`);
    await press(page, "I already have an account");
    await page.getByRole("link", { name: "Sign in with GitHub" }).click();
    await page.getByRole("link", { name: "Approve" }).click();
    await expect(page.getByRole("button", { name: "Accept the invitation" })).toBeVisible();
  });

  test("an invitation offers the way in through the organization's own App", async ({ page, fake }) => {
    await fake("account", { own: { acme: OWN }, github: "nowhere" });
    await page.goto(`/invitations/accept?organization=${SIGN_IN_CODE}#token=${INVITATION}`);
    await press(page, "I already have an account");
    await expect(page.getByRole("link", { name: "Sign in with GitHub" })).toHaveAttribute("href", `/auth/github/start?organization=${SIGN_IN_CODE}`);
  });

  test("GitHub sign-in goes on to the page that was wanted", async ({ page }) => {
    await page.goto(`/runs/${FAILED}`);
    await page.getByRole("link", { name: "Sign in with GitHub" }).click();
    await page.getByRole("link", { name: "Approve" }).click();
    await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
  });

  test("a GitHub account nobody knows is told what to do, and the way back is kept", async ({ page, fake }) => {
    await fake("account", { github: "nobody" });
    await page.goto(`/runs/${FAILED}`);
    await page.getByRole("link", { name: "Sign in with GitHub" }).click();
    await page.getByRole("link", { name: "Approve" }).click();
    await page.getByRole("link", { name: "Go to Sentinel" }).click();
    await expect(page.getByText("GitHub did not sign you in")).toBeVisible();
    await page.getByLabel("User name").fill("dana");
    await page.getByLabel("Password").fill(PASSWORD);
    await press(page, "Sign in");
    await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}$`));
    await page.goto("/login");
    await expect(page.getByText("GitHub did not sign you in")).toHaveCount(0);
  });

  test("signing in goes on to the controller's own pages, by password and by GitHub", async ({ page }) => {
    for (const way of ["password", "github"]) {
      await page.goto("/login?next=/device?user_code=WXYZ-1234");
      if (way === "password") {
        await page.getByLabel("User name").fill("dana");
        await page.getByLabel("Password").fill(PASSWORD);
        await press(page, "Sign in");
      } else {
        await page.getByRole("link", { name: "Sign in with GitHub" }).click();
        await page.getByRole("link", { name: "Approve" }).click();
      }
      await expect(page).toHaveURL(/\/device\?user_code=WXYZ-1234$/);
      await expect(page.getByText("WXYZ-1234")).toBeVisible();
      await page.context().clearCookies();
    }
  });

  test("the forgotten password page hides nothing behind a form that cannot work", async ({ page }) => {
    await page.goto("/login");
    await page.getByRole("link", { name: "Forgot your password?" }).click();
    await page.getByText("For the administrator").click();
    await expect(page.getByText("sentinel admin recover")).toBeVisible();
  });
});

test("an address is confirmed for the session that is open here", async ({ page, fake }) => {
  await fake("me", { email_verified: false });
  await fake("account", { verification: { password: PASSWORD, joins: true } });
  await page.goto(`/verify-email#token=${VERIFICATION}`);
  await expect(page.getByLabel("Password")).toHaveCount(0);
  await press(page, "Confirm my address");
  await expect(h1(page)).toHaveText("You are in");
});

test("a link of another account asks for that account's password", async ({ page }) => {
  await page.goto(`/verify-email#token=${VERIFICATION}`);
  await press(page, "Confirm my address");
  await expect(page.getByRole("alert").filter({ hasText: "another account" })).toBeVisible();
  await page.getByLabel("Password").fill(PASSWORD);
  await press(page, "Confirm my address");
  await expect(h1(page)).toHaveText("Your address is confirmed");
});

test("every end of an invitation is explained", async ({ page, fake }) => {
  const ends = [
    [null, "This invitation cannot be used"],
    ["already_member", "You are already a member"],
    ["verification_sent", "Confirm your address to join"],
    ["redeemed", "The invitation is accepted"],
  ] as const;
  for (const [invitation, title] of ends) {
    await fake("account", { invitation });
    await page.goto(`/invitations/accept#token=${INVITATION}`);
    await press(page, "Accept the invitation");
    await expect(h1(page)).toHaveText(title);
    // The same address with another fragment is not a new page to the browser.
    await page.goto("about:blank");
  }
  await page.goto("/invitations/accept#token=sntl_cut-off");
  await expect(h1(page)).toHaveText("Open the whole link");
});

test("a platform administrator is told that an invitation of the machine is not for them, and joins on the page", async ({ page, fake }) => {
  await fake("account", { invitation: "platform_administrator" });
  await fake("office", { platform: true, outside: true });
  await page.goto(`/invitations/accept#token=${INVITATION}`);
  await press(page, "Accept the invitation");
  await expect(h1(page)).toHaveText("Platform administrators join another way");
  await page.getByRole("link", { name: "Join acme" }).click();
  await expect(page.getByRole("dialog", { name: "Join acme?" })).toBeVisible();
});

test("an invitation can be accepted as somebody else", async ({ page }) => {
  await page.goto(`/invitations/accept#token=${INVITATION}`);
  await press(page, "Use another account");
  await expect(page.getByLabel("Email address")).toBeVisible();
  await press(page, "I already have an account");
  await expect(page.getByLabel("User name")).toBeVisible();
});

for (const theme of ["light", "dark"] as const) {
  test(`the pages before signing in pass the accessibility rules in the ${theme} theme`, async ({ page, fake, context }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ colorScheme: theme });
    const found: string[] = [];
    const see = async (name: string, address: string, then?: () => Promise<unknown>) => {
      for (const width of [360, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        await page.goto("about:blank");
        await page.goto(address);
        await page.waitForTimeout(300);
        await then?.();
        found.push(...(await audit(page, name)));
      }
    };
    await see("invitation", `/invitations/accept#token=${INVITATION}`);
    await see("confirm address, signed in", `/verify-email#token=${VERIFICATION}`);
    await context.clearCookies();
    await fake("session", { signedIn: false });
    await see("sign-in", "/login");
    await see("sign-up", "/register", () => press(page, "Create account"));
    await see("forgotten password", "/forgot-password", () => page.getByText("For the administrator").click());
    await see("confirm address", `/verify-email#token=${VERIFICATION}`);
    await see("new link", "/verify-email");
    await see("invitation, signed out", `/invitations/accept#token=${INVITATION}`);
    await see("incomplete invitation", "/invitations/accept");
    expect(found).toEqual([]);
  });
}
