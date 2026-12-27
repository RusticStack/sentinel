import { expect, test } from "./base.ts";

test.beforeEach(({ fake }) => fake("office", { admin: true, platform: true }));

test("an organization is suspended with a warning and reactivated", async ({ page }) => {
  await page.goto("/platform");
  await expect(page.getByRole("row", { name: /northwind/ })).toContainText("91 GiB of 100 GiB (the usual quota): nearly full");
  await expect(page.getByRole("row", { name: /research/ })).toContainText("no limit");
  await page.getByRole("button", { name: "Suspend northwind" }).click();
  const dialog = page.getByRole("dialog", { name: "Suspend northwind?" });
  await expect(dialog).toContainText("Its tokens and open invitations are revoked for good");
  await dialog.getByRole("button", { name: "Suspend" }).click();
  await expect(page.getByText("northwind is suspended: 2 jobs stopped, 3 tokens revoked.")).toBeVisible();
  await page.getByRole("button", { name: "Reactivate northwind" }).click();
  await expect(page.getByRole("button", { name: "Suspend northwind" })).toBeVisible();
});

test("a new organization leads to its members", async ({ page }) => {
  await page.goto("/platform");
  await page.getByLabel("Name").fill("acme");
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByLabel("Name")).toHaveAccessibleDescription(/This name is taken/);
  await page.getByLabel("Name").fill("contoso");
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page).toHaveURL(/\/organizations\/contoso\/members$/);
  await expect(page.getByLabel("Your reason")).toBeVisible();
});

test("an organization can have no limit, which is not the platform's", async ({ page, fake }) => {
  await page.goto("/organizations/acme/storage");
  await page.getByLabel("Most it may store", { exact: true }).selectOption({ label: "No limit" });
  await page.getByLabel("Warn at", { exact: true }).fill("90");
  await page.getByRole("button", { name: "Save limits" }).click();
  await expect(page.getByLabel("Warn at", { exact: true })).toHaveAccessibleDescription(/The most is 80/);
  await page.getByLabel("Warn at", { exact: true }).fill("");
  await page.getByRole("button", { name: "Save limits" }).click();
  await expect(page.getByText("The limits of acme are saved.")).toBeVisible();
  expect((await fake("changes"))[0].body).toEqual({ quota_bytes: 0, log_retention_secs: null, artifact_retention_secs: null, soft_percent: null, hard_percent: null });
  await page.reload();
  await expect(page.getByLabel("Most it may store", { exact: true })).toHaveValue("none");
});

test("applications are approved at once and rejected after a warning", async ({ page }) => {
  await page.goto("/platform/applications");
  await expect(page.getByRole("row", { name: /Somebody Unknown/ })).toContainText("Not confirmed: anybody could have typed it");
  await page.getByRole("button", { name: "Approve Ines Carvalho" }).click();
  await expect(page.getByText("Ines Carvalho can sign in now.")).toBeVisible();
  await page.getByRole("button", { name: "Reject Somebody Unknown" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("This is final.");
  await dialog.getByRole("button", { name: "Reject" }).click();
  await expect(page.getByText("Nobody is waiting.")).toBeVisible();
});

test("the registration policy is saved after a proof", async ({ page, fake }) => {
  await fake("office", { proven: false });
  await page.goto("/platform/registration");
  await page.getByRole("radio", { name: /^Anybody may apply/ }).check();
  await page.getByRole("button", { name: "Save policy" }).click();
  const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
  await proof.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "did not confirm" })).toBeVisible();
  await expect(page.getByRole("radio", { name: /^Anybody may apply/ })).toBeChecked();
  await page.getByRole("button", { name: "Save policy" }).click();
  await proof.getByLabel("Your password").fill("correct horse");
  await proof.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("The policy is saved.")).toBeVisible();
  await page.reload();
  await expect(page.getByRole("radio", { name: /^Anybody may apply/ })).toBeChecked();
});

test("a pool is created, given to an organization and withdrawn", async ({ page }) => {
  await page.goto("/platform/pools");
  await page.getByLabel("Name", { exact: true }).fill("default");
  await page.getByRole("button", { name: "Create pool" }).click();
  await expect(page.getByLabel("Name", { exact: true })).toHaveAccessibleDescription(/There is a pool with this name already/);
  await page.getByLabel("Name", { exact: true }).fill("gpu");
  await page.getByRole("button", { name: "Create pool" }).click();
  const row = page.getByRole("row", { name: /^gpu/ });
  await expect(row).toContainText("Nobody yet");
  await row.getByLabel("Let an organization use it").fill("nowhere");
  await row.getByRole("button", { name: "Allow" }).click();
  await expect(row.getByLabel("Let an organization use it")).toHaveAccessibleDescription(/There is no active organization with this name/);
  await row.getByLabel("Let an organization use it").fill("northwind");
  await row.getByRole("button", { name: "Allow" }).click();
  await row.getByRole("button", { name: "Withdraw gpu from northwind" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Withdraw" }).click();
  await expect(row).toContainText("Nobody yet");
});

test("storage, backups and the audit", async ({ page, fake }) => {
  await page.goto("/platform/storage");
  await expect(page.getByText("1.2 TiB free of 1.8 TiB")).toBeVisible();
  await page.getByRole("button", { name: "Back up now" }).click();
  await expect(page.getByText("The backup has started.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Backing up…" })).toBeVisible();
  await page.goto("/platform/audit");
  await expect(page.getByRole("row")).toHaveCount(51);
  await expect(page.getByRole("row", { name: /Platform override/ }).first()).toContainText("covering for the administrator on leave");
  for (const [section, match, what] of [
    ["", "/admin/tenants", "the organizations"],
    ["/applications", "/registrations", "the applications"],
    ["/registration", "/admin/policy", "the registration policy"],
    ["/pools", "/admin/pools", "the pools"],
    ["/storage", "/admin/storage", "the controller's disk"],
    ["/storage", "/admin/backups", "the backups"],
    ["/audit", "/admin/audit", "the audit"],
  ] as const) {
    await fake("mend");
    await fake("break", { match, times: 9 });
    await page.goto(`/platform${section}`);
    await expect(page.getByText(`Could not read ${what}.`)).toBeVisible();
  }
});
