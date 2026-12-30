/**
 * What somebody with hundreds of repositories does, against a real controller: `node test/many.ts <config.json>`, run by
 * `crates/sentinel-api/tests/web_browser.rs` before the pages are measured. `browser/walk.spec.ts` is the same walk with
 * the fake controller; this one shows that the controller agrees.
 */
import { readFile } from "node:fs/promises";
import { chromium, expect } from "@playwright/test";
import { confirmed } from "./browser/final.ts";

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
    await expect(page.locator("main h2").first()).toHaveText(`Failing${summary.standing.failing}`);
    for (let shown = 50; shown < summary.total; shown += 100) {
      await expect(page.getByText(`${shown} of ${summary.total}`)).toBeVisible();
      await page.getByRole("button", { name: /^Show \d+ more$/ }).click();
    }
    await expect(page.getByText(` of ${summary.total}`)).toHaveCount(0);
    // By the title of the link: a row that is not drawn yet has no inner text.
    const names = await page.getByRole("region", { name: "Repositories", exact: true }).getByRole("listitem").getByRole("link").evaluateAll((links) => links.flatMap((link) => link.getAttribute("title")?.match(/service-\d+/) ?? []));
    expect(names.length, "each of them").toBe(config.repositories);
    expect(new Set(names).size, "and none twice").toBe(config.repositories);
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
    await confirmed(page, "MANY_TOKEN", "Delete secret", config.password);
    // What is deleted stays in the list without a menu, for the jobs that still name it.
    await expect(page.getByRole("button", { name: "More about MANY_TOKEN" })).toHaveCount(0);
  });
  const joins = async (who: "kim" | "lee", role: "Reader" | "Operator", chosen: string | null) => {
    await page.goto("/organizations/acme/invitations");
    await page.getByRole("button", { name: "Add people" }).first().click();
    const adding = page.getByRole("dialog", { name: "Add people to acme" });
    await adding.getByLabel("Email address or user ID").fill(`${who}@example.com`);
    await adding.getByRole("radio", { name: new RegExp(`^${role}`) }).check();
    if (chosen) {
      await adding.getByLabel("Find a repository").fill(chosen);
      await adding.getByRole("checkbox", { name: chosen, exact: true }).check();
    } else await adding.getByRole("radio", { name: /^All of them/ }).check();
    await adding.getByRole("button", { name: "Add", exact: true }).click();
    const link = await page.getByRole("dialog").getByText(/^http.*\/invitations\/accept/).innerText();
    await page.getByRole("button", { name: "I have the link" }).click();
    await expect(page.getByRole("row", { name: new RegExp(`${who}@example\\.com`) })).toContainText(chosen ?? "All");

    const own = await browser.newContext({ baseURL: config.origin });
    const theirs = await own.newPage();
    theirs.on("pageerror", (error) => errors.push(error.message));
    await theirs.goto(link);
    await theirs.getByRole("button", { name: "I already have an account" }).click();
    await theirs.getByLabel("User name").fill(who);
    await theirs.getByLabel("Password").fill(config.password);
    await theirs.getByRole("button", { name: "Sign in", exact: true }).click();
    await theirs.getByRole("button", { name: "Accept the invitation" }).click();
    await expect(theirs.getByRole("heading", { level: 1 })).toHaveText("You joined acme");
    await theirs.goto("/repositories");
    await expect(theirs.locator("main").getByRole("listitem").filter({ hasText: chosen ?? "service-" }).first()).toBeVisible();
    const sees = (await (await theirs.request.get("/api/v1/repositories/summary?limit=100")).json()) as { total: number };
    expect(sees.total, `the repositories of ${who}`).toBe(chosen ? 1 : summary.total);
    await own.close();
  };
  /** What the administrator is told about them. */
  const seenAs = async (who: string, says: string | RegExp, may: string, rows: number) => {
    await page.goto(`/organizations/acme/members?q=${who}`);
    await more(who, "See as this person");
    await expect(page.getByText(says)).toBeVisible();
    const table = page.getByRole("table", { name: "Repositories they see" });
    await expect(table.getByRole("row").filter({ hasText: "Given here" }).filter({ hasText: may })).toHaveCount(rows);
  };
  await step("an invitation to every repository is accepted, and all of them are there at once", () => joins("kim", "Operator", null));
  await step("an invitation to one repository is accepted, and only that one exists", () => joins("lee", "Reader", "service-7"));
  await step("the administrator sees the same as they do, and why", async () => {
    await seenAs("kim", `kim sees all ${summary.total} repositories.`, "Read and run", 100);
    await seenAs("lee", `lee sees 1 repository. The other ${summary.total - 1} are not even listed for them.`, "Read", 1);
  });
  await step("the page about a member opens for every role", async () => {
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
