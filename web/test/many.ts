/**
 * What somebody with hundreds of repositories does, against a real controller: `node test/many.ts <config.json>`, run by
 * `crates/sentinel-api/tests/web_browser.rs` before the pages are measured. `browser/walk.spec.ts` is the same walk with
 * the fake controller; this one shows that the controller agrees.
 */
import { readFile } from "node:fs/promises";
import { chromium, expect } from "@playwright/test";

const config: { origin: string; username: string; password: string; repositories: number } = JSON.parse(await readFile(process.argv[2]!, "utf8"));
const browser = await chromium.launch();
const context = await browser.newContext({ baseURL: config.origin });
const page = await context.newPage();
const errors: string[] = [];
page.on("pageerror", (error) => errors.push(error.message));

async function step(name: string, work: () => Promise<unknown>) {
  await work();
  console.log(`ok: ${name}`);
}
const more = async (what: string, item: string) => {
  await page.getByRole("button", { name: `More about ${what}` }).click();
  await page.getByRole("menuitem", { name: item }).click();
};

try {
  await page.goto("/repositories");
  await page.getByLabel("User name").fill(config.username);
  await page.getByLabel("Password").fill(config.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.locator("main h2").first().waitFor();
  const summary = (await (await page.request.get("/api/v1/repositories/summary?tenant=acme&order=standing&limit=1")).json()) as { total: number; standing: Record<string, number> };
  expect(summary.total).toBeGreaterThanOrEqual(config.repositories);
  await step("the list of repositories begins with what fails, and goes on to the last one", async () => {
    await expect(page.locator("main h2").first()).toHaveText(`Failing on the default branch${summary.standing.failing}`);
    for (let shown = 100; shown < summary.total; shown += 100) {
      await expect(page.getByText(`${shown} of ${summary.total}`)).toBeVisible();
      await page.getByRole("button", { name: /^Show \d+ more$/ }).click();
    }
    await expect(page.getByText(` of ${summary.total}`)).toHaveCount(0);
    const names = await page.getByRole("region", { name: "Repositories", exact: true }).getByRole("listitem").filter({ hasText: "service-" }).allInnerTexts();
    expect(new Set(names.map((text) => text.match(/service-\d+/)![0])).size, "each of them, and none twice").toBe(config.repositories);
  });
  await step("a repository is found by a part of its name", async () => {
    await page.goto("/repositories");
    await page.getByLabel("Find a repository").fill(`service-${config.repositories - 1}`);
    await expect(page.getByText(/^1 with/)).toBeVisible();
    await expect(page).toHaveURL(/\?q=service-/);
  });
  await step("a secret goes to every repository, and back to chosen ones", async () => {
    await page.goto("/organizations/acme/secrets");
    await page.getByRole("button", { name: "Add a secret" }).first().click();
    const adding = page.getByRole("dialog");
    await adding.getByLabel("Name", { exact: true }).fill("MANY_TOKEN");
    await adding.getByLabel("Value", { exact: true }).fill("not a real secret");
    await adding.getByRole("button", { name: "Add secret" }).click();
    const reach = page.getByRole("dialog", { name: "Repositories that get MANY_TOKEN" });
    await reach.getByRole("radio", { name: /^All repositories, new ones too/ }).check();
    await reach.getByRole("button", { name: "Give it to all" }).click();
    await reach.getByRole("button", { name: "Close" }).first().click();
    const row = page.getByRole("row", { name: /^MANY_TOKEN/ });
    await expect(row).toContainText("All repositories, new ones too");
    await more("MANY_TOKEN", "Repositories that get it");
    await reach.getByRole("radio", { name: /^Chosen ones/ }).check();
    await reach.getByRole("button", { name: "Only chosen ones" }).click();
    await expect(reach.getByText(/^\d+ of \d+ may use it|^All \d+ may use it/)).toBeVisible();
    await reach.getByRole("button", { name: "Close" }).first().click();
    await expect(row).not.toContainText("new ones too");
    await more("MANY_TOKEN", "Delete");
    await page.getByRole("alertdialog").getByRole("button", { name: "Delete secret" }).click();
    await expect(row).toHaveCount(0);
  });
  await step("an invitation opens every repository", async () => {
    await page.goto("/organizations/acme/invitations");
    await page.getByRole("button", { name: "Add people" }).first().click();
    const adding = page.getByRole("dialog", { name: "Add people to acme" });
    await adding.getByLabel("Email address or user ID").fill("kim@example.com");
    await adding.getByRole("radio", { name: /^All of them/ }).check();
    await adding.getByRole("button", { name: "Add", exact: true }).click();
    await page.getByRole("button", { name: "I have the link" }).click();
    await expect(page.getByRole("row", { name: /kim@example\.com/ })).toContainText("All");
  });
  await step("an administrator sees what a member sees, and why", async () => {
    await page.goto("/organizations/acme/members");
    const { members } = (await (await page.request.get("/api/v1/tenants/acme/members")).json()) as { members: { display_name: string | null; username: string | null; kind: string; role: string }[] };
    for (const role of ["admin", "reader", "operator"]) {
      const member = members.find((each) => each.kind === "person" && each.role === role);
      if (!member) continue;
      await page.goto("/organizations/acme/members");
      await page.getByRole("table").getByRole("link", { name: member.display_name ?? member.username ?? "" }).first().click();
      await expect(page.getByRole("heading", { level: 1 })).toContainText("acme");
      await expect(page.getByRole("region", { name: "Pages of acme" })).toBeVisible();
      if (role === "admin") await expect(page.getByText(new RegExp(`all ${summary.total} repositories`))).toBeVisible();
      console.log(`    ${role}: ${await page.locator("main header p, main p").first().innerText()}`);
    }
  });
  expect(errors).toEqual([]);
} catch (error) {
  console.error(`The page was ${page.url()} and said:\n${(await page.locator("body").innerText().catch(() => "")).slice(0, 600)}`);
  console.error((error as Error).message.slice(0, 1500));
  process.exitCode = 1;
} finally {
  await browser.close();
}
