import type { Page } from "@playwright/test";
import { LOG_WRAP_COOKIE } from "../../src/components/shell/cookies.ts";
import { FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT } from "../fake/data.ts";
import { expect, listening, test } from "./base.ts";

/** Opens a page whose script does not come until the returned function is called, as on a slow line or a slow device. */
async function drawn(page: Page, address: string) {
  let come = () => {};
  const coming = new Promise<void>((resolve) => (come = resolve));
  await page.route("**/_next/static/**/*.js", async (route) => {
    await coming;
    await route.continue();
  });
  await page.goto(address, { waitUntil: "commit" });
  return come;
}

test.describe("signed out", () => {
  test.use({ signedIn: false });

  test("a sign-in that is sent before the page's script is there signs in, and its password is in no address", async ({ page, fake }) => {
    await fake("session", { signedIn: false });
    const asked: string[] = [];
    page.on("request", (request) => asked.push(request.url()));
    const come = await drawn(page, "/login?next=/runs");
    await page.getByLabel("User name").fill("dana");
    await page.getByLabel("Password").fill("correct horse");
    await page.keyboard.press("Enter");
    come();
    await expect(page).toHaveURL(/\/runs$/);
    expect(asked.filter((url) => /correct|dana/.test(url))).toEqual([]);
  });
});

test.describe("without the page's script", () => {
  test.use({ signedIn: false, javaScriptEnabled: false });

  for (const [name, address, user, button] of [["sign-in", "/login?next=/runs", "User name", "Sign in"], ["sign-up", "/register", "Email address", "Create account"]] as const) {
    test(`a ${name} that the browser sends by itself has nothing of it in the address`, async ({ page, fake }) => {
      await fake("session", { signedIn: false });
      await page.goto(address);
      await page.getByLabel(user).fill("dana@example.test");
      await page.getByLabel("Password", { exact: true }).fill("correct horse");
      const sent = page.waitForRequest((request) => request.isNavigationRequest());
      await page.getByRole("button", { name: button, exact: true }).click();
      for (const url of [(await sent).url(), page.url()]) expect(url).not.toMatch(/username|email|password|dana|correct/);
    });
  }
});

test("a button that was pressed again and again before the page's script was there does its work once", async ({ page, fake }) => {
  await fake("approval", { rests: true });
  const sent: string[] = [];
  page.on("request", (request) => request.method() === "POST" && sent.push(new URL(request.url()).pathname));
  const come = await drawn(page, `/runs/${LIVE}`);
  const approve = page.getByRole("button", { name: "Approve deploy-to-staging-environment" });
  for (let i = 0; i < 3; i++) await approve.click();
  come();
  await expect(page.getByText("deploy-to-staging-environment goes on.")).toBeVisible();
  expect(sent.filter((path) => path.endsWith("/approve"))).toHaveLength(1);
});

test("what was chosen and typed before the page's script was there is what is saved", async ({ page, fake }) => {
  await fake("office", { admin: true, platform: true });
  let come = await drawn(page, "/organizations/acme/storage");
  await page.getByLabel("Most it may store", { exact: true }).selectOption({ label: "No limit" });
  await page.getByLabel("Warn at", { exact: true }).fill("70");
  come();
  await page.getByRole("button", { name: "Save limits" }).click();
  await expect(page.getByText("The limits of acme are saved.")).toBeVisible();
  expect((await fake("changes")).at(-1).body).toMatchObject({ quota_bytes: 0, soft_percent: 70 });

  come = await drawn(page, "/platform/registration");
  const anybody = page.getByRole("radio", { name: /^Anybody may apply/ });
  await anybody.check();
  come();
  await page.getByRole("button", { name: "Save policy" }).click();
  await expect(page.getByText("The policy is saved.")).toBeVisible();
  await page.unrouteAll();
  await page.reload();
  await expect(anybody).toBeChecked();
});

test("keys that were pressed before the page's script was there are not lost", async ({ page }) => {
  const come = await drawn(page, "/");
  await expect(page.getByRole("list", { name: "Needs you" })).toBeVisible();
  await page.keyboard.press("g");
  await page.keyboard.press("r");
  come();
  await expect(page).toHaveURL(/\/runs$/);
});

test("a key of a part that the page takes over later than its frame is not lost", async ({ page, fake }) => {
  await fake("slow", { match: "/runs", ms: 2_000 });
  await page.goto("/runs", { waitUntil: "commit" });
  await listening(page);
  const links = page.locator("main li[data-run] a");
  await page.keyboard.press("j");
  await page.keyboard.press("j");
  await expect(links.nth(1)).toBeFocused();
});

test("a link works before the page's script is there", async ({ page }) => {
  await drawn(page, "/");
  await page.getByRole("complementary", { name: "Sidebar" }).getByRole("link", { name: "Runs", exact: true }).click({ noWaitAfter: true });
  await expect(page).toHaveURL(/\/runs$/);
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 390, height: 664 }, hasTouch: true, isMobile: true });

  test("the line of the error is on the first screen also in the font that comes after the page", async ({ page, context, fake }) => {
    await fake("ugly", { workers: 1 });
    await context.addCookies([{ name: LOG_WRAP_COOKIE, value: "1", url: "http://127.0.0.1" }]);
    await drawn(page, `/runs/${FAILED}`);
    const line = page.getByRole("region", { name: /^Log of/ }).locator(".log-row.bg-fail-tint");
    await expect(line).toBeVisible();
    await page.evaluate(() => document.fonts.ready.then(() => new Promise(requestAnimationFrame)));
    expect(await page.evaluate(() => document.fonts.check("12px Geist Mono"))).toBe(true);
    const { y, height } = (await line.boundingBox())!;
    expect(y + height).toBeLessThanOrEqual(664);
  });
});

test("a log that was scrolled or pressed before the page's script was there goes on from that", async ({ page, fake }) => {
  const log = page.getByRole("region", { name: /^Log of/ });
  await fake("log", { attempt: LIVE_ATTEMPT, lines: Array.from({ length: 80 }, (_, i) => `case_${i}`) });
  let come = await drawn(page, `/runs/${LIVE}?attempt=${LIVE_ATTEMPT}&seq=20`);
  await expect(log).toBeVisible();
  await log.evaluate((port) => port.scrollTo(0, port.scrollHeight));
  come();
  await expect(page.getByRole("button", { name: "Following" })).toBeVisible();
  await fake("log", { attempt: LIVE_ATTEMPT, lines: ["it went on"] });
  await expect(log.getByText("it went on")).toBeInViewport();

  come = await drawn(page, `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await log.locator(".log-number").getByText("24", { exact: true }).click();
  come();
  await expect(page.getByRole("region", { name: "Selected lines" })).toContainText("Line 24");
});
