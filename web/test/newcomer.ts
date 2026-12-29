/**
 * How somebody who has never heard of this deployment comes in, against a real controller that sends mail: invited by
 * address, an account, the address confirmed from the mailbox, a second factor, and then exactly what they were given.
 * `node test/newcomer.ts <config.json>`, run by `crates/sentinel-api/tests/web_browser.rs`.
 */
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { type BrowserContext, chromium, expect, type Page } from "@playwright/test";
import { totp } from "./totp.ts";

const config: { origin: string; username: string; password: string; /** Where the mails arrive. */ mails: string; given: string; hidden: string[]; run: string } = JSON.parse(await readFile(process.argv[2]!, "utf8"));
const ADDRESS = "jo@example.com";
const PASSWORD = "seven unrelated badgers";
/** In the names of another organization, its repository, and one of this organization that Jo was not given. */
const SECRET = /unseen/i;

interface Mail {
  to: string[];
  subject: string;
  text: string;
  html: string;
}
let read = 0;
/** The next mail, and the one link in it. */
async function mail(): Promise<Mail & { link: string }> {
  await expect.poll(async () => (await readdir(config.mails)).filter((name) => name.endsWith(".json")).length, { timeout: 30_000 }).toBeGreaterThan(read);
  const found: Mail = JSON.parse(await readFile(path.join(config.mails, `${++read}.json`), "utf8"));
  expect(found.to).toEqual([ADDRESS]);
  expect(`${found.subject}\n${found.text}\n${found.html}`).not.toMatch(SECRET);
  const links = found.text.match(/https?:\/\/\S+/g) ?? [];
  expect(links, found.text).toHaveLength(1);
  expect(links[0]!.startsWith(`${config.origin}/`), links[0]).toBe(true);
  return { ...found, link: links[0]! };
}

const browser = await chromium.launch();
const errors: string[] = [];
let last: Page | undefined;
const opened = async (context: BrowserContext) => {
  last = await context.newPage();
  last.on("pageerror", (error) => errors.push(error.message));
  return last;
};
const machine = () => browser.newContext({ baseURL: config.origin });
async function step(name: string, work: () => Promise<unknown>) {
  await work();
  console.log(`ok: ${name}`);
}
const signIn = async (page: Page, name: string, password: string) => {
  await page.getByLabel("User name").fill(name);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
};
const status = async (context: BrowserContext, at: string) => (await context.request.get(at)).status();

try {
  const admins = await machine();
  const admin = await opened(admins);
  await step("an administrator invites an address to one repository", async () => {
    await admin.goto("/organizations/acme/invitations");
    await signIn(admin, config.username, config.password);
    await admin.getByRole("button", { name: "Add people" }).first().click();
    const adding = admin.getByRole("dialog", { name: "Add people to acme" });
    await adding.getByLabel("Email address or user ID").fill(ADDRESS);
    await adding.getByRole("radio", { name: /^Reader/ }).check();
    await adding.getByRole("checkbox", { name: "app", exact: true }).check();
    await adding.getByRole("button", { name: "Add", exact: true }).click();
    await expect(admin.getByText(`An invitation is on its way to ${ADDRESS}.`)).toBeVisible();
  });

  const theirs = await machine();
  const jo = await opened(theirs);
  await step("the invitation arrives, and its link leads to a new account", async () => {
    const invitation = await mail();
    expect(invitation.text).toContain("acme");
    await jo.goto(invitation.link);
    await expect(jo.getByRole("heading", { level: 1 })).toHaveText("You are invited");
    await jo.getByLabel("Email address").fill(ADDRESS);
    await jo.getByLabel("Your name").fill("Jo");
    await jo.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await jo.getByRole("button", { name: "Create account" }).click();
    await expect(jo.getByRole("heading", { level: 1 })).toHaveText("Confirm your address to join");
  });
  const confirmation = await mail();
  await step("before the address is confirmed the account opens nothing", async () => {
    const early = await machine();
    const page = await opened(early);
    await page.goto("/");
    await signIn(page, ADDRESS, PASSWORD);
    await expect(page.getByText("That name and password do not match an account.")).toBeVisible();
    expect(await status(early, "/api/v1/tenants")).toBe(401);
    await early.close();
  });
  await step("the mailbox alone is not enough, and with the password the address is confirmed", async () => {
    // On another machine: a mail is often read on the phone.
    const phone = await browser.newContext({ baseURL: config.origin, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    const page = await opened(phone);
    await page.goto(confirmation.link);
    await page.getByLabel("Password", { exact: true }).fill("not the password at all");
    await page.getByRole("button", { name: "Confirm my address" }).click();
    await expect(page.getByText("That is not the password of the account this link belongs to.")).toBeVisible();
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Confirm my address" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("You are in");
    await phone.close();
    const again = await machine();
    const spent = await opened(again);
    await spent.goto(confirmation.link);
    await spent.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await spent.getByRole("button", { name: "Confirm my address" }).click();
    await expect(spent.getByRole("heading", { level: 1 })).toHaveText("This link cannot be used");
    await again.close();
  });

  let key = "";
  await step("Jo signs in with the address and sets up a second factor", async () => {
    await jo.goto("/login?next=/account");
    await signIn(jo, ADDRESS, PASSWORD);
    await expect(jo).toHaveURL(/\/account$/);
    const section = jo.getByRole("region", { name: "Authenticator app" });
    await section.getByRole("button", { name: "Set up an app" }).click();
    await section.getByLabel("Your password").fill(PASSWORD);
    await section.getByRole("button", { name: "Set up an app" }).click();
    key = (await section.getByText(/^([A-Z2-7]{4} )+[A-Z2-7]{1,4}$/).textContent())!.replaceAll(" ", "");
    await section.getByLabel("Code from the app").fill(totp(key));
    await section.getByRole("button", { name: "Turn it on" }).click();
    await jo.getByRole("region", { name: "Store your recovery codes" }).getByRole("button", { name: "I have stored them" }).click();
    await expect(section.getByText("10 recovery codes left.")).toBeVisible();
  });
  await step("a new session is asked for the second factor by a change that needs it", async () => {
    await theirs.clearCookies();
    await jo.goto("/account");
    await signIn(jo, ADDRESS, PASSWORD);
    const section = jo.getByRole("region", { name: "Authenticator app" });
    await section.getByRole("button", { name: "Replace the codes" }).click();
    const asked = jo.getByRole("dialog");
    // Each code works once, and the one of this half minute was used above.
    await asked.getByLabel(/code/i).first().fill(totp(key, 1));
    await asked.getByRole("button", { name: "Confirm", exact: true }).click();
    await jo.getByRole("region", { name: "Store your recovery codes" }).getByRole("button", { name: "I have stored them" }).click();
  });

  await step("Jo sees the one repository, and nothing says that there is more", async () => {
    const api = async (at: string) => (await theirs.request.get(at)).json();
    const { tenants } = await api("/api/v1/tenants");
    expect(tenants.map(({ slug, role }: { slug: string; role: string }) => [slug, role])).toEqual([["acme", "reader"]]);
    const summary = await api("/api/v1/repositories/summary?order=standing");
    expect(summary.repositories.map(({ id }: { id: string }) => id)).toEqual([config.given]);
    expect([summary.total, summary.organizations.length]).toEqual([1, 1]);
    const { runs } = await api("/api/v1/runs?limit=100");
    expect(runs.length).toBeGreaterThan(0);
    for (const at of ["/", "/runs", "/repositories", "/queue", "/workers", "/history", "/organizations", "/organizations/acme", "/organizations/acme/repositories", "/account", `/repositories/${config.given}`, `/runs/${config.run}`]) {
      await jo.goto(at);
      await expect(jo.locator("main h1").first(), at).toBeAttached();
      // The whole document, with what its scripts carry.
      expect((await (await theirs.request.get(at)).text()).match(SECRET)?.[0], at).toBeUndefined();
      expect((await jo.locator("body").innerText()).match(SECRET)?.[0], at).toBeUndefined();
    }
    await jo.goto("/repositories");
    await expect(jo.getByRole("region", { name: "Repositories", exact: true }).getByRole("listitem")).toHaveCount(1);
    for (const at of ["/organizations/unseen-company", "/organizations/unseen-company/repositories", "/organizations/nobody", "/platform", ...config.hidden.map((id) => `/repositories/${id}`)]) {
      await jo.goto(at);
      await expect(jo.getByRole("heading", { level: 1 }), at).toHaveText(await (async () => {
        const page = await opened(theirs);
        await page.goto("/repositories/00000000-0000-4000-8000-000000000000");
        const text = await page.getByRole("heading", { level: 1 }).innerText();
        await page.close();
        return text;
      })());
    }
  });
  await step("the administrator sees Jo as a member, and the invitation as used", async () => {
    await admin.goto("/organizations/acme/members?q=Jo");
    await expect(admin.getByRole("row").filter({ hasText: "Jo" })).toContainText(/reader/i);
    await admin.goto("/organizations/acme/invitations");
    await expect(admin.getByRole("button", { name: `More about ${ADDRESS}` })).toHaveCount(0);
  });
  expect(errors).toEqual([]);
} catch (error) {
  if (last) console.error(`The last page was ${last.url().replace(/#.*/, "")} and said:\n${(await last.locator("body").innerText().catch(() => "")).slice(0, 1500)}`);
  console.error((error as Error).message.slice(0, 2500));
  process.exitCode = 1;
} finally {
  await browser.close();
}
