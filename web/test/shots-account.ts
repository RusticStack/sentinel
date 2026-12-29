/** The accounts, first-run and GitHub App pages for `shots.ts`. */
import type { Page } from "@playwright/test";
import { APP, CODE, GITHUB_STATE, INVITATION, NO_APP, OWN, PASSWORD, SETUP_TOKEN, VERIFICATION } from "./fake/account.ts";
import type { Shot } from "./shots.ts";

type Fake = (what: string, body?: object) => Promise<unknown>;
const press = (page: Page, name: string | RegExp) => page.getByRole("button", { name }).click();

export function accountShots(fake: Fake): Record<string, Shot> {
  const account = (body: object) => () => fake("account", body);
  const enrolled = { security: { password: true, mfa: { enrolled: true, pending: false, recovery_codes_remaining: 3 }, identities: [{ provider: "github", organization: null, linked_ms: Date.now() - 40 * 86_400_000 }], github_links: [{ organization: null }], organization: null } };
  const open = (mail_configured: boolean) => account({ setup: { open: true, mail_configured } });

  /** Goes through the wizard up to, and not past, step `to`. */
  const wizard = (to: number, then?: (page: Page) => Promise<unknown>) => async (page: Page) => {
    const fill: ((page: Page) => Promise<unknown>)[] = [
      (p) => p.getByLabel("Setup token").fill(SETUP_TOKEN),
      async (p) => {
        await p.getByLabel("Email address").fill("root@example.test");
        await p.getByLabel("Your name").fill("Robin Adeyemi");
        await p.getByLabel("Password", { exact: true }).fill(PASSWORD);
      },
      async () => {},
      async (p) => {
        await p.getByLabel("Name", { exact: true }).fill("Acme CI");
        await p.getByLabel("First organization").fill("acme");
      },
      async () => {},
    ];
    for (const step of fill.slice(0, to - 1)) {
      await step(page);
      await press(page, "Next");
      await page.waitForTimeout(150);
    }
    await then?.(page);
  };

  return {
    "login-github-refused": { path: "/login", signedOut: true, cookies: { "sentinel-return": "/" } },
    register: { path: "/register", signedOut: true, whole: true, then: (page) => page.getByLabel("Password", { exact: true }).fill("a password 2026") },
    "register-errors": { path: "/register", signedOut: true, whole: true, then: (page) => press(page, "Create account") },
    "register-closed": {
      path: "/register",
      signedOut: true,
      whole: true,
      before: account({ registration: "closed" }),
      then: async (page) => {
        await page.getByLabel("Email address").fill("sam@example.test");
        await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
        await press(page, "Create account");
      },
    },
    "register-done": {
      path: "/register",
      signedOut: true,
      then: async (page) => {
        await page.getByLabel("Email address").fill("sam@example.test");
        await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
        await press(page, "Create account");
      },
    },
    "forgot-password": { path: "/forgot-password", signedOut: true, whole: true, then: (page) => page.getByText("For the administrator").click() },
    verify: {
      path: `/verify-email#token=${VERIFICATION}`,
      signedOut: true,
      then: async (page) => {
        await page.getByLabel("Password").fill("wrong");
        await press(page, "Confirm my address");
      },
    },
    "verify-spent": { path: `/verify-email#token=${VERIFICATION}`, signedOut: true, before: account({ verification: null }), then: async (page) => {
      await page.getByLabel("Password").fill("any");
      await press(page, "Confirm my address");
    } },
    "invitation-new": { path: `/invitations/accept#token=${INVITATION}`, signedOut: true, whole: true },
    invitation: { path: `/invitations/accept#token=${INVITATION}` },
    "invitation-joined": { path: `/invitations/accept#token=${INVITATION}`, then: (page) => press(page, "Accept the invitation") },
    "invitation-unusable": { path: `/invitations/accept#token=${INVITATION}`, before: account({ invitation: null }), then: (page) => press(page, "Accept the invitation") },
    "invitation-platform": { path: `/invitations/accept#token=${INVITATION}`, before: account({ invitation: "platform_administrator" }), then: (page) => press(page, "Accept the invitation") },
    "setup-1-token": { path: "/setup", signedOut: true, before: open(false), then: (page) => press(page, "Next") },
    "setup-2-administrator": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(2) },
    "setup-3-accounts": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(3) },
    "setup-4-deployment": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(4) },
    "setup-5-email": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(5, (page) => page.getByText("Turn email on").click()) },
    "setup-5-email-test": { path: "/setup", signedOut: true, whole: true, before: open(true), then: wizard(5, async (page) => {
      await page.getByLabel("Send a test to").fill("bad@example.test");
      await press(page, "Send");
    }) },
    "setup-6-review": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(6) },
    "setup-7-secure": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(6, (page) => press(page, "Finish setup")) },
    "setup-8-next": { path: "/setup", signedOut: true, whole: true, before: open(false), then: wizard(6, async (page) => {
      await press(page, "Finish setup");
      await press(page, "Not now");
    }) },
    "setup-closed": { path: "/setup", signedOut: true },
    account: { path: "/account", whole: true },
    "account-enrolled": { path: "/account", whole: true, before: account(enrolled) },
    "account-unconfirmed": { path: "/account", before: () => fake("me", { email_verified: false }), then: (page) => press(page, "Send the link again") },
    "account-errors": { path: "/account", whole: true, then: (page) => press(page, "Change password") },
    "account-broken": { path: "/account", whole: true, before: () => fake("break", { match: "/me/security", times: 9 }) },
    "account-key": {
      path: "/account",
      then: async (page) => {
        await page.getByLabel("Your password").fill(PASSWORD);
        await press(page, "Set up an app");
        await page.getByRole("img", { name: /QR code/ }).scrollIntoViewIfNeeded();
      },
    },
    "account-codes": {
      path: "/account",
      then: async (page) => {
        await page.getByLabel("Your password").fill(PASSWORD);
        await press(page, "Set up an app");
        await page.getByLabel("Code from the app").fill(CODE);
        await press(page, "Turn it on");
      },
    },
    "step-up": {
      path: "/account",
      before: account(enrolled),
      then: async (page) => {
        await press(page, "Replace the codes");
        await page.getByLabel("Code from your authenticator app").fill("000000");
        await press(page, "Confirm");
      },
    },
    "account-sign-out-app": { path: "/account", then: (page) => press(page, "Sign out Sentinel command line") },
    "github-app": { path: "/setup/github", whole: true, before: async () => { await fake("me", { super_admin: true }); await account({ app: APP })(); } },
    "github-app-create": {
      path: "/setup/github",
      whole: true,
      before: async () => {
        await fake("me", { super_admin: true });
        await account({ app: { ...NO_APP, webhook_reachable: false, reason: "private_address" } })();
      },
    },
    "org-github-own": { path: "/organizations/dana/github", whole: true, before: account({ own: { dana: OWN } }) },
    "org-github-shared": { path: "/organizations/dana/github", whole: true, before: account({ app: APP }) },
    "org-github-none": { path: "/organizations/dana/github", whole: true },
    "org-github-remove": { path: "/organizations/dana/github", before: account({ own: { dana: OWN } }), then: (page) => press(page, "Remove the App") },
    "account-through-app": { path: "/account", before: account({ security: { ...enrolled.security, organization: "acme" } }) },
    "github-created": { path: `/setup/github/created?code=abc&state=${GITHUB_STATE}` },
    "github-installed-elsewhere": {
      path: `/setup/github/installed?installation_id=1&setup_action=install&state=${GITHUB_STATE}`,
      before: account({ elsewhere: "dana-on-github", security: { ...enrolled.security, identities: [{ provider: "github", organization: null, linked_ms: 1 }] } }),
      then: (page) => page.getByText("I do want dana-on-github").click(),
    },
    "github-installed-unlinked": { path: `/setup/github/installed?installation_id=1&setup_action=install&state=${GITHUB_STATE}` },
  };
}
