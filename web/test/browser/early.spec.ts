import type { Page } from "@playwright/test";
import { FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT } from "../fake/data.ts";
import { expect, test } from "./base.ts";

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

test("a link works before the page's script is there", async ({ page }) => {
  await drawn(page, "/");
  await page.getByRole("complementary", { name: "Sidebar" }).getByRole("link", { name: "Runs", exact: true }).click({ noWaitAfter: true });
  await expect(page).toHaveURL(/\/runs$/);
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
