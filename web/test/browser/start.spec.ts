import type { Page } from "@playwright/test";
import { FAILED, runId } from "../fake/data.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";

const APP = "/repositories/repo_app";
const form = (page: Page) => page.getByRole("dialog", { name: "Start a run of app" });

async function open(page: Page) {
  await page.goto(APP);
  await expect(async () => {
    await page.getByRole("button", { name: "Start a run" }).click();
    await expect(form(page)).toBeVisible({ timeout: 1000 });
  }).toPass();
  return form(page);
}

async function onBranch(page: Page, branch: string) {
  await form(page).getByRole("button", { name: /^Branch/ }).click();
  await expect(page.getByRole("combobox", { name: "Find the branch" })).toBeFocused();
  await page.keyboard.type(branch);
  await expect(page.getByRole("dialog", { name: "Choose the branch" }).getByRole("option")).toHaveCount(1);
  await page.keyboard.press("Enter");
  await expect(form(page).getByRole("button", { name: /^Branch/ })).toContainText(branch);
}

test("a run is started from the form its pipeline declares, and its page opens", async ({ page }) => {
  const dialog = await open(page);
  await expect(dialog.getByRole("button", { name: /^Branch/ })).toContainText("main");
  // One that does not say `manual` is no choice.
  await expect(dialog.getByLabel("Pipeline").getByRole("option")).toHaveText(["deploy", "nightly"]);
  await expect(dialog.getByLabel("target")).toHaveAccessibleDescription("Where it goes");
  await expect(dialog.getByLabel("workers")).toHaveValue("2");
  expect(await audit(page, "start a run")).toEqual([]);

  // Nothing is chosen for somebody, and what is wrong is told at its place.
  await dialog.getByRole("button", { name: "Start the run" }).click();
  await expect(dialog.getByText("Choose one.")).toBeVisible();
  await expect(dialog.getByLabel("target")).toBeFocused();
  await dialog.getByLabel("target").selectOption("staging");
  await dialog.getByLabel("version").fill("v0");
  await dialog.getByLabel("workers").fill("9");
  await dialog.getByRole("button", { name: "Start the run" }).click();
  await expect(dialog.getByText("Give a whole number from 1 to 8.")).toBeVisible();
  await dialog.getByLabel("workers").fill("4");
  await dialog.getByLabel(/^slow_tests/).check();

  // What only the controller knows, too.
  await dialog.getByRole("button", { name: "Start the run" }).click();
  await expect(dialog.getByLabel("version")).toHaveAccessibleDescription(/It must be 3 to 40 bytes\./);
  await dialog.getByLabel("version").fill("v2.1");
  const sent = page.waitForRequest((request) => request.method() === "POST" && request.url().endsWith("/repos/app/runs"));
  await page.keyboard.press("Enter");
  const body = (await sent).postDataJSON();
  expect(body.name).toBe("deploy");
  expect(body.source).toEqual({ ref: "refs/heads/main", sha: "41f0c2e9".repeat(5) });
  expect(body.pipeline).toBeUndefined();
  expect(body.inputs).toEqual({ note: "", slow_tests: true, target: "staging", version: "v2.1", workers: 4 });
  await expect(page).toHaveURL(/\/runs\/run_/);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("main");
});

test("another branch brings its own pipelines, and one without any says what to write", async ({ page }) => {
  const dialog = await open(page);
  await onBranch(page, "checkout/one-page-with-saved-addresses");
  await expect(dialog.getByText("nightly runs soak.")).toBeVisible();
  await onBranch(page, "only-pushes");
  await expect(dialog.getByText("No pipeline on only-pushes is started by hand. Add manual to its on in .sentinel.yml, for example on: [push, manual].")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Start the run" })).toHaveCount(0);
  await onBranch(page, "broken");
  await expect(dialog.getByText(/not valid\. Line 7: jobs\.test\.timeuot/)).toBeVisible();
  await onBranch(page, "bare");
  await expect(dialog.getByText(/^bare has no \.sentinel\.yml/)).toBeVisible();
});

test("S opens the form and Escape leaves it, on a phone it fits", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto(APP);
  await expect(async () => {
    await page.keyboard.press("s");
    await expect(form(page)).toBeVisible({ timeout: 500 });
  }).toPass();
  await expect(form(page).getByLabel("target")).toBeVisible();
  expect(await form(page).evaluate((dialog) => dialog.contains(document.activeElement))).toBe(true);
  const { x, width } = (await form(page).boundingBox())!;
  expect(x).toBeGreaterThanOrEqual(0);
  expect(x + width).toBeLessThanOrEqual(390);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.keyboard.press("Escape");
  await expect(form(page)).toHaveCount(0);
});

test("somebody who may only read is offered no start", async ({ page, fake }) => {
  await fake("session", { tenants: [{ slug: "acme", role: "reader", kind: "organization", membership: "app" }] });
  await page.goto(APP);
  await expect(page.locator("main li[data-run]").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Start a run" })).toHaveCount(0);
});

test("a source that cannot be read says so in the form", async ({ page, fake }) => {
  await fake("break", { match: "/repos/app/start", status: 502, times: 9 });
  const dialog = await open(page);
  await expect(dialog.getByRole("alert").first()).not.toBeEmpty();
  await expect(dialog.getByRole("button", { name: "Close" }).first()).toBeVisible();
});

test("a passed run goes again as a whole, after a question", async ({ page }) => {
  await page.goto(`/runs/${runId(3)}`);
  const question = page.getByRole("alertdialog", { name: "Run every job again?" });
  await expect(async () => {
    await page.getByRole("button", { name: "Run again" }).click();
    await expect(question).toBeVisible({ timeout: 1000 });
  }).toPass();
  await question.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByText("test runs again.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel run" })).toBeVisible();
});

test("a failed run goes again as a whole from its menu", async ({ page }) => {
  await page.goto(`/runs/${FAILED}`);
  const question = page.getByRole("alertdialog", { name: "Run every job again?" });
  await expect(async () => {
    await page.getByRole("button", { name: "More", exact: true }).click({ timeout: 1000 });
    await page.getByRole("menuitem", { name: "Run all jobs again" }).click({ timeout: 1000 });
    await expect(question).toBeVisible({ timeout: 1000 });
  }).toPass();
  await question.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByText(/^\d+ jobs run again\.$/)).toBeVisible();
});
