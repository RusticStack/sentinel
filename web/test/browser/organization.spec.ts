import type { Page } from "@playwright/test";
import { BOT, importOf, NEWCOMER, RUI } from "../fake/office.ts";
import { expect, test } from "./base.ts";
import { confirmed } from "./final.ts";

const org = (section = "") => `/organizations/acme${section}`;
/** The page as it is seen: what a server streams stands outside of it until it is put in its place. */
const main = (page: Page) => page.locator("#main");

test("a member sees the pages that are for members", async ({ page }) => {
  await page.goto("/organizations");
  await page.getByRole("link", { name: "acme" }).click();
  await expect(page.getByRole("heading", { name: "acme", level: 1 })).toBeVisible();
  const pages = page.getByRole("navigation", { name: "Pages of acme" });
  await expect(pages.getByRole("link", { name: "Repositories" })).toBeVisible();
  await expect(pages.getByRole("link", { name: "Members" })).toHaveCount(0);
  await page.goto(org("/members"));
  await expect(page.getByText("You may not see this.")).toBeVisible();
  await expect(page.getByText("It takes the role administrator in acme.")).toBeVisible();
  await expect(page.getByRole("main").getByRole("button", { name: "Try again" })).toHaveCount(0);
});

test("the repositories say what GitHub has not been told, and the page for that alone leads to them", async ({ page }) => {
  await page.goto(org("/sync"));
  await expect(page).toHaveURL(/\/organizations\/acme\/repositories$/);
  await expect(main(page).getByText("1 more than a minute behind on GitHub.")).toBeVisible();
  await expect(page.getByRole("row", { name: /storefront-web/ })).toContainText("3 results and 1 event waiting for 9 min");
  // The one that waits stands above the others.
  await expect(page.getByRole("row").nth(2)).toContainText("storefront-web");
});

test.describe("as an administrator", () => {
  test.beforeEach(({ fake }) => fake("office", { admin: true }));

  test("every page that could not be read says so", async ({ page, fake }) => {
    for (const [section, match, what] of [
      ["/members", "/members", "the members of acme"],
      ["/invitations", "/invitations", "the invitations of acme"],
      ["/repositories", "/repos", "the repositories"],
      ["/service-accounts", "/members", "the service accounts"],
      ["/secrets", "/secrets", "the secrets of acme"],
      ["/storage", "/storage", "the storage of acme"],
      ["/runner", "/runner-mode", "whether it is on"],
      ["/activity", "/audit", "the activity of acme"],
    ] as const) {
      await fake("mend");
      await fake("break", { match, times: 9 });
      await page.goto(org(section));
      await expect(main(page).getByText(`Could not read ${what}.`)).toBeVisible();
    }
  });

  test("a member's last visit and second factor stand in the row", async ({ page }) => {
    await page.goto(org("/members"));
    const row = page.getByRole("row", { name: /Mina Haddad/ });
    await expect(row).toContainText("Off");
    await expect(page.getByRole("columnheader", { name: "Last here" })).toBeVisible();
    await expect(page.getByRole("row", { name: /release-bot/ })).not.toContainText(/On|Off|Never/);
  });

  test("a role is chosen in the row, and the last administrator stays", async ({ page, fake }) => {
    await page.goto(org("/members"));
    const role = page.getByRole("button", { name: /role of Rui Tavares$/ });
    await role.focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.getByRole("menuitemradio", { name: /^Reader/ })).toBeFocused();
    await expect(page.getByRole("menuitemradio", { name: /^Operator/ })).toBeChecked();
    expect(await fake("changes")).toEqual([]);
    await page.keyboard.press("Enter");
    await expect(page.getByText("Rui Tavares is now a reader.")).toBeVisible();
    // The row has moved to the readers, and the focus with it.
    await expect(role).toHaveText("Reader");
    await expect(role).toBeFocused();

    await page.getByRole("button", { name: /role of Dana Okafor$/ }).click();
    await page.getByRole("menuitemradio", { name: /^Operator/ }).click();
    const dialog = page.getByRole("alertdialog", { name: "Give up administering acme?" });
    await dialog.getByRole("button", { name: "Give it up" }).click();
    await expect(dialog.getByRole("alert")).toHaveText("The tenant's last administrator keeps the admin role.");
  });

  test("making an administrator asks for a proof, and declining changes nothing", async ({ page, fake }) => {
    await fake("office", { proven: false });
    await page.goto(org("/members"));
    const promote = async () => {
      await page.getByRole("button", { name: /role of Rui Tavares$/ }).click();
      await page.getByRole("menuitemradio", { name: /^Administrator/ }).click();
    };
    await promote();
    const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
    await expect(proof.getByLabel("Your password")).toBeFocused();
    await proof.getByLabel("Your password").fill("wrong");
    await page.keyboard.press("Enter");
    await expect(proof.getByLabel("Your password")).toHaveAccessibleDescription(/That password was not accepted/);
    await page.keyboard.press("Escape");
    await expect(page.getByText("The role of Rui Tavares did not change. Nothing was changed, because you did not confirm that it is you.")).toBeVisible();
    await promote();
    await proof.getByLabel("Your password").fill("correct horse");
    await page.keyboard.press("Enter");
    await expect(page.getByText("Rui Tavares is now an administrator.")).toBeVisible();
  });

  test("a second factor can be proved with a recovery code or an app", async ({ page, fake }) => {
    await fake("office", { proven: false, mfa: true });
    await page.goto(org("/service-accounts"));
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByLabel("Name", { exact: true }).fill("deploy-bot");
    await page.getByRole("dialog").getByRole("button", { name: "Create account" }).click();
    const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
    await proof.getByRole("button", { name: /recovery code/ }).click();
    await expect(proof.getByLabel("Recovery code")).toBeFocused();
    await proof.getByRole("button", { name: "Use the app" }).click();
    await proof.getByLabel("Code from your authenticator app").fill("123 456");
    await proof.getByRole("button", { name: "Confirm" }).click();
    await expect(page.getByRole("heading", { name: "deploy-bot" })).toBeVisible();
  });

  test("a member is added by ID and removed after a warning", async ({ page }) => {
    await page.goto(org("/members"));
    await page.getByRole("button", { name: "Add people" }).click();
    const adding = page.getByRole("dialog", { name: "Add people to acme" });
    const field = adding.getByLabel("Email address or user ID");
    const add = adding.getByRole("button", { name: "Add", exact: true });
    await adding.getByRole("radio", { name: /^None yet/ }).check();
    await field.fill("rui");
    await add.click();
    await expect(field).toHaveAccessibleDescription(/A name is not enough/);
    await field.fill("usr_00000000");
    await add.click();
    await expect(field).toHaveAccessibleDescription(/Part of this ID is missing/);
    await field.fill("usr_00000000-0000-4000-8000-000000000000");
    await add.click();
    await expect(field).toHaveAccessibleDescription(/No active account has this ID/);
    await field.fill(NEWCOMER);
    await add.click();
    // They see nothing before they are given a repository, so that is the next question.
    await expect(adding).toBeHidden();
    const giving = page.getByRole("dialog", { name: "Repositories of the new member" });
    await expect(giving.getByRole("button", { name: "Save" })).toBeDisabled();
    await giving.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("row", { name: /New Person/ })).toBeVisible();

    const more = page.getByRole("button", { name: "More about New Person" });
    await more.click();
    await page.getByRole("menuitem", { name: "Remove from acme" }).click();
    const dialog = page.getByRole("alertdialog", { name: "Remove New Person from acme?" });
    await expect(dialog).toContainText("New Person loses access to every repository of acme at once.");
    await page.keyboard.press("Escape");
    await expect(more).toBeFocused();
    await more.click();
    await page.getByRole("menuitem", { name: "Remove from acme" }).click();
    await dialog.getByRole("button", { name: "Remove" }).click();
    await expect(page.getByRole("row", { name: /New Person/ })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Members", level: 1 })).toBeFocused();
  });

  test("members from GitHub say when they were confirmed and are not changed here", async ({ page, fake }) => {
    const member = (n: number, display_name: string, synced_ms: number | null) => ({ user: `usr_${n}`, display_name, username: null, kind: "person", role: "reader", active: true, source: "github", synced_ms });
    await fake("office", { admin: true, set: { members: { acme: [member(1, "Priya Raman", Date.now() - 240_000), member(2, "Tomás Rivera", null)] } } });
    await page.goto(org("/members"));
    await expect(page.getByRole("row", { name: /Priya Raman/ })).toContainText("GitHub, confirmed 4 min ago");
    await expect(page.getByRole("row", { name: /Tomás Rivera/ })).toContainText("GitHub, not confirmed yet");
    await expect(page.getByRole("button", { name: /role of/ })).toHaveCount(0);
    await page.getByRole("button", { name: "More about Priya Raman" }).click();
    await expect(page.getByRole("menuitem")).toHaveText(["What you can see", "Repositories they see", "Copy user ID"]);
  });

  test("many members are found by typing, and drawn a hundred at a time", async ({ page, fake }) => {
    const members = Array.from({ length: 140 }, (_, i) => ({ user: `usr_${i}`, display_name: `Person ${i}`, username: `person.${i}`, kind: "person", role: i ? "reader" : "admin", active: true, source: "app", synced_ms: null }));
    await fake("office", { admin: true, set: { members: { acme: members } } });
    await page.goto(org("/members"));
    const rows = page.getByRole("button", { name: /^More about/ });
    await expect(rows).toHaveCount(100);
    await page.getByRole("button", { name: "Show more" }).click();
    await expect(rows).toHaveCount(140);
    await page.getByLabel("Find a member").fill("person.77");
    await expect(rows).toHaveCount(1);
    await page.getByLabel("Find a member").fill("nobody at all");
    await expect(page.getByText("Nobody matches")).toBeVisible();
    await page.getByRole("button", { name: "Show all members" }).click();
    await expect(rows).toHaveCount(140);
  });

  test("an address gets an invitation, as a link where the controller sends no email", async ({ page, fake }) => {
    await page.goto(org("/members"));
    const invitations = page.getByRole("navigation", { name: "Pages of acme" }).getByRole("link", { name: /^Invitations/ });
    await expect(invitations).toHaveText("Invitations1");
    const invite = async (email: string) => {
      await page.getByRole("button", { name: "Add people" }).click();
      const adding = page.getByRole("dialog", { name: "Add people to acme" });
      await adding.getByLabel("Email address or user ID").fill(email);
      await adding.getByRole("radio", { name: /^Operator/ }).check();
      await adding.getByRole("radio", { name: /^None yet/ }).check();
      await adding.getByRole("button", { name: "Add", exact: true }).click();
    };
    await invite("kim@example.test");
    const link = page.getByRole("dialog", { name: "Send this link to kim@example.test" });
    await expect(link).toContainText("/invitations/accept#token=sntl_");
    // It would be gone for good.
    await page.keyboard.press("Escape");
    await page.keyboard.press("Escape");
    await expect(link).toBeVisible();
    await link.getByRole("button", { name: "I have the link" }).click();
    await expect(link).toBeHidden();
    await expect(invitations).toHaveText("Invitations2");
    expect((await fake("changes")).at(-1).body).toEqual({ email: "kim@example.test", role: "operator", expires_in_secs: 7 * 86_400 });

    await invitations.click();
    await expect(page.getByRole("row", { name: /kim@example.test/ })).toContainText("6 days left");
    await page.getByRole("button", { name: "Withdraw the invitation of kim@example.test" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Withdraw" }).click();
    await expect(page.getByRole("row", { name: /kim@example.test/ })).toContainText("Withdrawn");
    await expect(invitations).toHaveText("Invitations1");

    await fake("office", { set: { mail: true } });
    await invite("lee@example.test");
    await expect(page.getByText("An invitation is on its way to lee@example.test.")).toBeVisible();
  });

  test("a changed role is taken back from the message", async ({ page, fake }) => {
    await page.goto(org("/members"));
    await page.getByRole("button", { name: "Operator, role of Rui Tavares" }).click();
    await page.getByRole("menuitemradio", { name: /^Reader/ }).click();
    await expect(page.getByText("Rui Tavares is now a reader.")).toBeVisible();
    await page.getByRole("button", { name: "Undo" }).click();
    await expect(page.getByText("Rui Tavares is now an operator.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Operator, role of Rui Tavares" })).toBeVisible();
    expect((await fake("changes")).map(({ body }: { body: unknown }) => body)).toEqual([{ role: "reader" }, { role: "operator" }]);
  });

  test("the members can come from GitHub once it is connected", async ({ page, fake }) => {
    await fake("office", { set: { domains: ["example.test"] } });
    await page.goto(org("/members"));
    await expect(main(page).getByText("Whoever confirms an address at example.test joins as a reader.")).toBeVisible();
    const choose = async () => {
      await page.getByRole("button", { name: "Change who may join" }).click();
      await page.getByRole("radio", { name: /^GitHub decides/ }).check();
      await page.getByRole("button", { name: "Save" }).click();
    };
    await choose();
    await expect(page.getByRole("alert").filter({ hasText: "is not connected to an organization on GitHub yet" })).toBeVisible();
    await page.keyboard.press("Escape");
    await fake("office", { set: { settings: { acme: { slug: "acme", kind: "organization", membership: "app", github_installation: true, created_ms: 1 } } } });
    await choose();
    await expect(page.getByText("Members and their roles come from the organization on GitHub.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Add people" })).toHaveCount(0);
  });

  test("the list says whose an invitation is", async ({ page }) => {
    await page.goto(org("/invitations"));
    await expect(page.getByRole("row", { name: /GitHub account 6161/ })).toContainText("Expired");
    await expect(page.getByRole("row", { name: /Anybody with the link/ })).toContainText("Withdrawn");
  });

  test("an invitation opens repositories, and says so in the list", async ({ page, fake }) => {
    // Whoever has no account cannot get one through GitHub alone, so people are invited there too.
    await fake("office", { set: { settings: { acme: { slug: "acme", kind: "organization", membership: "app", github_installation: true, created_ms: 1 } } } });
    await page.goto(org("/invitations"));
    await page.getByRole("button", { name: "Add people" }).click();
    const adding = page.getByRole("dialog", { name: "Add people to acme" });
    const add = adding.getByRole("button", { name: "Add", exact: true });
    await adding.getByLabel("Email address or user ID").fill("kim@example.test");
    await add.click();
    await expect(adding.getByText("Choose a repository, or say that they get none yet.")).toBeVisible();
    await adding.getByRole("checkbox", { name: "app", exact: true }).check();
    await add.click();
    const link = page.getByRole("dialog", { name: "Send this link to kim@example.test" });
    await expect(link).toContainText("They see app as soon as they join.");
    expect((await fake("changes")).at(-1).body).toEqual({ email: "kim@example.test", role: "reader", expires_in_secs: 7 * 86_400, repositories: ["app"], access: ["read"] });
    await link.getByRole("button", { name: "I have the link" }).click();
    await expect(page.getByRole("row", { name: /kim@example.test/ })).toContainText("app");

    await page.getByRole("button", { name: "Add people" }).click();
    await adding.getByLabel("Email address or user ID").fill("lee@example.test");
    await adding.getByRole("radio", { name: /^Administrator/ }).check();
    await expect(adding.getByRole("radio", { name: /^All of them/ })).toHaveCount(0);
    await adding.getByRole("radio", { name: /^Operator/ }).check();
    await adding.getByRole("radio", { name: /^All of them/ }).check();
    await add.click();
    await page.getByRole("button", { name: "I have the link" }).click();
    expect((await fake("changes")).at(-1).body).toMatchObject({ role: "operator", repositories: "all", access: ["read", "run"] });
    await expect(page.getByRole("row", { name: /lee@example.test/ })).toContainText("All");
  });

  test("an administrator looks at what a member sees, and why", async ({ page, fake }) => {
    await page.goto(org("/members"));
    await page.getByRole("button", { name: "More about Rui Tavares" }).click();
    await page.getByRole("menuitem", { name: "See as this person" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("acme, as Rui Tavares sees it");
    await expect(page.getByText(/They find the pages empty/)).toBeVisible();
    await fake("office", { set: { given: { app: [{ user: RUI, access: ["read", "run"] }] } } });
    await page.reload();
    await expect(page.getByText(/Rui Tavares sees 1 repository\. The other \d+ are not even listed for them\./)).toBeVisible();
    const row = page.getByRole("table", { name: "Repositories they see" }).getByRole("row", { name: /^app/ });
    await expect(row).toContainText("Given here");
    await expect(page.getByRole("main").getByRole("button", { name: /add|give|change|remove|set|role/i })).toHaveCount(0);
    const pages = page.getByRole("region", { name: "Pages of acme" });
    await expect(pages.getByRole("listitem").filter({ hasText: "Members" })).toHaveText("MembersNot shown");
    expect(await fake("changes")).toEqual([]);
    await page.getByRole("link", { name: "Change it under Members" }).click();
    await expect(page).toHaveURL(/\/members\?q=Rui/);
  });

  test("access to a repository starts from nothing chosen", async ({ page, fake }) => {
    await page.goto(org("/repositories"));
    await page.getByRole("table").getByRole("link", { name: "app", exact: true }).click();
    await page.getByRole("button", { name: "Set access" }).click();
    const dialog = page.getByRole("dialog");
    for (const option of await dialog.getByRole("radio").all()) await expect(option).not.toBeChecked();
    await dialog.getByRole("button", { name: "Replace access" }).click();
    await expect(dialog.getByText("Choose what they may do.")).toBeVisible();
    await dialog.getByLabel("Member").selectOption({ label: "Rui Tavares" });
    await expect(dialog.getByRole("radio", { name: /^None/ })).toBeChecked();
    expect(await fake("changes")).toEqual([]);
    await dialog.getByRole("radio", { name: /^Read and run/ }).check();
    await dialog.getByRole("checkbox", { name: /set the repository's secrets/ }).check();
    await dialog.getByRole("button", { name: "Replace access" }).click();
    await expect(page.getByText("Rui Tavares has the new access.")).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({ access: ["read", "run", "secrets"] });
  });

  test("a secret for every repository, and back to chosen ones", async ({ page, fake }) => {
    await page.goto(org("/secrets"));
    const row = page.getByRole("row", { name: /^NPM_TOKEN/ });
    const ask = async () => {
      await page.getByRole("button", { name: "More about NPM_TOKEN" }).click();
      await page.getByRole("menuitem", { name: "Repositories that get it" }).click();
    };
    await ask();
    const dialog = page.getByRole("dialog", { name: "Repositories that get NPM_TOKEN" });
    await expect(dialog.getByRole("switch", { name: "app may use NPM_TOKEN" })).toBeChecked();
    await dialog.getByRole("radio", { name: /^All repositories, new ones too/ }).check();
    await expect(dialog.getByText(/whoever can change a pipeline in any repository of acme can use NPM_TOKEN/)).toBeVisible();
    expect(await fake("changes"), "choosing changes nothing yet").toEqual([]);
    await dialog.getByRole("button", { name: "Give it to all" }).click();
    await expect(page.getByText("Every repository of acme gets NPM_TOKEN, new ones too.")).toBeVisible();
    await dialog.getByRole("button", { name: "Close" }).first().click();
    await expect(row).toContainText("All repositories, new ones too");
    expect((await fake("changes")).at(-1).body).toEqual({ repositories: "all" });

    await page.goto(org("/secrets?repo=app"));
    await expect(page.getByRole("row", { name: /^NPM_TOKEN/ })).toContainText("Every job that names it, in all of acme");
    await expect(page.getByRole("button", { name: "More about NPM_TOKEN" })).toHaveCount(0);

    await page.goto(org("/secrets"));
    await ask();
    await dialog.getByRole("radio", { name: /^Chosen ones/ }).check();
    await expect(dialog.getByText("No job that gets it today loses it.")).toBeVisible();
    await dialog.getByRole("button", { name: "Only chosen ones" }).click();
    await expect(dialog.getByRole("switch", { name: "app may use NPM_TOKEN" })).toBeChecked();
    expect((await fake("changes")).at(-1).body).toEqual({ repositories: "chosen", keep: true });
  });

  test("the page of secrets says which runs get them", async ({ page }) => {
    await page.goto(org("/secrets?repo=app"));
    const run = (name: string) => page.getByRole("listitem").filter({ hasText: name }).filter({ visible: true });
    for (const name of ["Push, tag, merge queue", "Pull request from a branch", "On a schedule", "Started by hand or by an agent"]) {
      await expect(run(name).getByLabel("Gets them", { exact: true })).toBeVisible();
    }
    for (const name of ["Started with a pipeline sent along", "Pull request from a fork"]) {
      await expect(run(name).getByLabel("Never gets them")).toBeVisible();
    }
  });

  test("a secret only for jobs that somebody approved", async ({ page, fake }) => {
    await fake("office", { admin: true, proven: false });
    await page.goto(org("/secrets?repo=app"));
    const row = page.getByRole("row", { name: /^DEPLOY_KEY/ });
    const ask = async () => {
      await page.getByRole("button", { name: "More about DEPLOY_KEY" }).click();
      await page.getByRole("menuitem", { name: "Require an approval" }).click();
    };
    await ask();
    const dialog = page.getByRole("dialog", { name: "Who must approve before a job gets DEPLOY_KEY?" });
    await expect(dialog.getByRole("radio", { name: /^Every job/ })).toBeChecked();
    await dialog.getByRole("radio", { name: /who did not cause the run/ }).check();
    expect(await fake("changes"), "choosing changes nothing yet").toEqual([]);
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(row).toContainText("Only jobs approved by an administrator who did not cause the run");
    expect((await fake("changes")).at(-1).body).toEqual({ approval: "not_author" });
    await ask();
    await expect(dialog.getByRole("radio", { name: /who did not cause the run/ })).toBeChecked();

    // More took no proof; less takes one.
    await dialog.getByRole("radio", { name: /^Every job/ }).check();
    await dialog.getByRole("button", { name: "Save" }).click();
    const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
    await expect(proof).toBeVisible();
    await proof.getByLabel("Your password").press("Escape");
    await expect(dialog.getByText("Nothing was changed, because you did not confirm that it is you.")).toBeVisible();
    await expect(row).toContainText("Only jobs approved by an administrator who did not cause the run");
  });

  test("the list of a secret is whole with more repositories than one answer holds", async ({ page, fake }) => {
    await fake("ninety", { more: 151 });
    await page.goto(org("/secrets"));
    await page.getByRole("button", { name: "More about REGISTRY_LOGIN" }).click();
    await page.getByRole("menuitem", { name: "Repositories that get it" }).click();
    const dialog = page.getByRole("dialog", { name: "Repositories that get REGISTRY_LOGIN" });
    await dialog.getByRole("radio", { name: /^All repositories/ }).check();
    await dialog.getByRole("button", { name: "Give it to all" }).click();
    await dialog.getByRole("radio", { name: /^Chosen ones/ }).check();
    await dialog.getByRole("button", { name: "Only chosen ones" }).click();
    await expect(dialog.getByText("192 of 192 may use it.")).toBeVisible();
    await expect(dialog.getByRole("switch", { name: "old-151 may use REGISTRY_LOGIN" })).toBeChecked();
  });

  test("a secret goes in and never comes out", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByRole("button", { name: "Add a secret" }).click();
    const dialog = page.getByRole("dialog", { name: "Add a secret to app" });
    const value = dialog.getByLabel("Value", { exact: true });
    await dialog.getByLabel("Name", { exact: true }).fill("deploy_key");
    await expect(dialog.getByText("DEPLOY_KEY exists. This replaces its value")).toBeVisible();
    await value.fill("abc");
    await dialog.getByRole("button", { name: "Replace value" }).click();
    await expect(value).toHaveAccessibleDescription(/Use at least 4 characters/);
    await value.fill("line one\nline two\n");
    await dialog.getByRole("button", { name: "Replace value" }).click();
    await expect(page.getByText("DEPLOY_KEY has the new value.")).toBeVisible();
    await expect(dialog).toHaveCount(0);
    const [change] = await fake("changes");
    expect(change.body).toEqual({ raw: "line one\nline two\n" });
    expect(change.headers["if-match"]).toBe("2");
    expect(await page.content()).not.toContain("line one");
  });

  test("a new secret is given to its job in the same step", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByRole("button", { name: "Add a secret" }).click();
    const dialog = page.getByRole("dialog", { name: "Add a secret to app" });
    await dialog.getByLabel("Name", { exact: true }).fill("SENTRY_DSN");
    await dialog.getByLabel("Value", { exact: true }).fill("a value");
    // The jobs there are, and a name that no job has yet.
    const job = dialog.getByLabel("Job", { exact: true });
    await expect(job.getByRole("option", { name: "clippy" })).toHaveCount(1);
    await job.selectOption("Another job…");
    const other = dialog.getByLabel("Another job", { exact: true });
    await dialog.getByRole("button", { name: "Add secret" }).click();
    await expect(other).toHaveAccessibleDescription(/Enter the job's name/);
    expect(await fake("changes")).toEqual([]);
    await other.fill("deploy");
    await expect(dialog.getByText("No job of that name yet.")).toBeVisible();
    await dialog.getByLabel("Step", { exact: true }).selectOption("Another step…");
    await dialog.getByLabel("Another step", { exact: true }).fill("push");
    await dialog.getByRole("button", { name: "Add secret" }).click();
    await expect(page.getByRole("row", { name: /SENTRY_DSN/ })).toContainText("deploy, step push");
    await page.getByRole("button", { name: "More about SENTRY_DSN" }).click();
    await page.getByRole("menuitem", { name: "Jobs that get it" }).click();
    await expect(page.getByRole("dialog").getByRole("listitem")).toContainText("No job of that name yet");
  });

  test("the import from GitHub Actions gives the command, the file for it by hand, and shows what came", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByRole("button", { name: "Import from GitHub Actions" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText("sentinel secret import-actions --tenant acme --repo app", { exact: true })).toBeVisible();
    await dialog.getByRole("button", { name: "Do it by hand instead" }).click();
    await dialog.getByRole("button", { name: "Make the workflow" }).click();
    await expect(dialog.getByLabel("Names", { exact: true })).toHaveAccessibleDescription(/Enter the names/);
    await dialog.getByLabel("Names", { exact: true }).fill("api-token");
    await dialog.getByRole("button", { name: "Make the workflow" }).click();
    await expect(dialog.getByLabel("Names", { exact: true })).toHaveAccessibleDescription(/API-TOKEN cannot be a name here/);
    expect(await fake("changes")).toEqual([]);
    await dialog.getByLabel("Names", { exact: true }).fill("api_token, sentry_dsn");
    await dialog.getByLabel("Environment", { exact: true }).fill("production");
    await dialog.getByRole("button", { name: "Make the workflow" }).click();
    await expect(dialog.getByText("git switch --orphan sentinel-import-0123456789abcdef")).toBeVisible();
    await expect(dialog.getByLabel("The workflow")).toContainText("id-token: write");
    expect((await fake("changes"))[0].body).toEqual({ names: ["API_TOKEN", "SENTRY_DSN"], environment: "production", runner: null, replace: false });

    // Nothing says how to push before Sentinel knows the commit.
    await expect(dialog.getByText("git push origin", { exact: false })).toHaveCount(0);
    const commit = dialog.getByLabel(/The commit, as the last command printed it/);
    await commit.fill("0123abc");
    await dialog.getByRole("button", { name: "Continue" }).click();
    await expect(commit).toHaveAccessibleDescription(/all 40 characters/);
    await commit.fill("0123456789ABCDEF0123456789abcdef01234567");
    await dialog.getByRole("button", { name: "Continue" }).click();
    await expect(dialog.getByText("git push origin sentinel-import-0123456789abcdef")).toBeVisible();
    expect((await fake("changes")).at(-1).body).toEqual({ sha: "0123456789abcdef0123456789abcdef01234567" });

    // The run comes, and the window says so by itself.
    const names = [
      { name: "API_TOKEN", result: "stored", message: "stored" },
      { name: "SENTRY_DSN", result: "bad_value", message: "not stored: GitHub gave no value" },
    ];
    const delivered = importOf(Date.now(), { state: "delivered", workflow: undefined, delivered: { at_ms: Date.now(), run: "9001", attempt: 1, names } });
    await fake("office", { set: { imports: { app: [delivered] } } });
    await expect(dialog.getByRole("heading", { name: "1 of 2 secrets stored in app" })).toBeVisible();
    await expect(dialog.getByRole("listitem").filter({ hasText: "SENTRY_DSN" })).toContainText("Not stored: GitHub gave no value.");
    await dialog.getByRole("button", { name: "Done" }).click();
    await expect(dialog).toHaveCount(0);
  });

  test("an import that cannot work says why, and an open one can be ended", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=infrastructure"));
    await page.getByRole("button", { name: "Import from GitHub Actions" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText(/This repository is not connected through a GitHub App/)).toBeVisible();
    await expect(dialog.getByText(/sentinel secret import-actions/)).toHaveCount(0);
    await fake("office", { set: { imports: { app: [importOf(Date.now())] } } });
    await page.goto(org("/secrets?repo=app"));
    await page.getByRole("button", { name: "Import from GitHub Actions" }).click();
    await dialog.getByRole("button", { name: "End this import" }).click();
    await expect(dialog.getByRole("heading", { name: "Import the secrets of app from GitHub Actions" })).toBeVisible();
  });

  test("the list says that a run of GitHub brought a secret", async ({ page }) => {
    await page.goto(org("/secrets?repo=app"));
    await expect(page.getByRole("row", { name: /CARGO_TOKEN/ })).toContainText("from GitHub");
    await expect(page.getByRole("row", { name: /DEPLOY_KEY/ })).not.toContainText("from GitHub");
  });

  test("a deleted secret says which job still expects it, and is not taken for one of the organization", async ({ page }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByRole("button", { name: "Add a secret" }).click();
    const dialog = page.getByRole("dialog", { name: "Add a secret to app" });
    await dialog.getByLabel("Name", { exact: true }).fill("SENTRY_DSN");
    await dialog.getByLabel("Value", { exact: true }).fill("a value");
    await dialog.getByLabel("Job", { exact: true }).selectOption("Another job…");
    await dialog.getByLabel("Another job", { exact: true }).fill("deploy");
    await dialog.getByRole("button", { name: "Add secret" }).click();
    await page.getByRole("button", { name: "More about SENTRY_DSN" }).click();
    await page.getByRole("menuitem", { name: "Delete" }).click();
    await confirmed(page, "SENTRY_DSN", "Delete secret");
    await expect(page.getByRole("row", { name: /SENTRY_DSN/ })).toHaveCount(1);
    await expect(page.getByRole("row", { name: /SENTRY_DSN/ })).toContainText("deploy still expects it");
  });

  test("a secret that somebody else changed is not overwritten", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await fake("break", { match: "/secrets/DEPLOY_KEY", status: 409, body: { code: "conflict", message: "not allowed from the current state" } });
    await page.getByRole("button", { name: "More about DEPLOY_KEY" }).click();
    await page.getByRole("menuitem", { name: "Replace the value" }).click();
    const dialog = page.getByRole("dialog", { name: "Replace the value of DEPLOY_KEY" });
    await dialog.getByLabel("Value", { exact: true }).fill("another value");
    await dialog.getByRole("button", { name: "Replace value" }).click();
    await expect(dialog.getByText(/Somebody else changed this secret/)).toBeVisible();
    await expect(dialog.getByLabel("Value", { exact: true })).toHaveValue("another value");
  });

  test("deleting a secret says that its value is destroyed", async ({ page }) => {
    await page.goto(org("/secrets"));
    await page.getByRole("button", { name: "More about NPM_TOKEN" }).click();
    await page.getByRole("menuitem", { name: "Delete" }).click();
    await expect(page.getByRole("dialog")).toContainText("Every version of its value is destroyed and cannot be brought back.");
    await confirmed(page, "NPM_TOKEN", "Delete secret");
    await expect(page.getByRole("row", { name: /^Deleted/ })).toContainText("The values are destroyed.");
    await expect(page.getByRole("button", { name: "More about NPM_TOKEN" })).toHaveCount(0);
  });

  test("a secret of the organization is allowed and given in one step, and taken away again", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByRole("button", { name: "Use a secret of acme" }).click();
    const use = page.getByRole("dialog", { name: "Use a secret of acme in app" });
    await use.getByLabel("Secret", { exact: true }).selectOption("REGISTRY_LOGIN");
    await use.getByLabel("Job", { exact: true }).selectOption("test");
    await use.getByRole("button", { name: "Allow and give" }).click();
    const row = page.getByRole("row", { name: /REGISTRY_LOGIN/ });
    await expect(row).toContainText("test");
    expect((await fake("changes")).map(({ path }: { path: string }) => path.replace(/\?.*/, ""))).toEqual(["/tenants/acme/secrets/REGISTRY_LOGIN/allow", "/tenants/acme/secret-bindings/REGISTRY_LOGIN"]);
    await page.getByRole("button", { name: "More about REGISTRY_LOGIN" }).click();
    await page.getByRole("menuitem", { name: "Jobs that get it" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Take away from test" }).click();
    await expect(page.getByRole("dialog")).toContainText("No job gets it yet.");
  });

  test("the repositories that may use a secret are switched one by one", async ({ page }) => {
    await page.goto(org("/secrets"));
    await page.getByRole("button", { name: "More about REGISTRY_LOGIN" }).click();
    await page.getByRole("menuitem", { name: "Repositories that get it" }).click();
    const dialog = page.getByRole("dialog", { name: "Repositories that get REGISTRY_LOGIN" });
    const app = dialog.getByRole("switch", { name: "app may use REGISTRY_LOGIN" });
    await expect(app).not.toBeChecked();
    await app.click();
    await expect(app).toBeChecked();
    await dialog.getByRole("button", { name: "Close" }).last().click();
    await expect(page.getByRole("row", { name: /REGISTRY_LOGIN/ })).toContainText("app");
  });

  test("a secret is given to every repository at once, and says how far it came", async ({ page, fake }) => {
    await fake("ninety");
    await page.goto(org("/secrets"));
    await page.getByRole("button", { name: "More about REGISTRY_LOGIN" }).click();
    await page.getByRole("menuitem", { name: "Repositories that get it" }).click();
    const dialog = page.getByRole("dialog", { name: "Repositories that get REGISTRY_LOGIN" });
    await dialog.getByLabel("Find a repository").fill("sdk-");
    await dialog.getByRole("button", { name: "Allow these 3" }).click();
    await expect(dialog.getByText("3 of 41 may use it.")).toBeVisible();
    // Allowed alone would be nothing: a job gets it only when it is given as well.
    const made = (await fake("changes")).map(({ path }: { path: string }) => path.replace(/\?.*/, ""));
    expect(made.filter((path: string) => path.endsWith("/secret-bindings/REGISTRY_LOGIN"))).toHaveLength(3);
    await dialog.getByLabel("Find a repository").fill("");
    await fake("break", { match: "repo=api-schemas", status: 500, times: 9 });
    await dialog.getByRole("button", { name: "Allow the other 38" }).click();
    await expect(dialog.getByRole("alert")).toContainText(/of 38 may use it now, the rest not\./);
  });

  test("somebody is given many repositories at once, and what they have stays as it is", async ({ page, fake }) => {
    await fake("ninety");
    const { office } = await import("../fake/office.ts");
    const { user } = office().members.acme!.find(({ display_name }) => display_name === "Rui Tavares")!;
    await fake("office", { set: { given: { catalog: [{ user, access: ["read", "secrets"] }], claims: [{ user, access: ["read"] }] } } });
    await page.goto("/organizations/northwind/members");
    await page.getByRole("button", { name: "More about Rui Tavares" }).click();
    await page.getByRole("menuitem", { name: "Repositories they see" }).click();
    const dialog = page.getByRole("dialog", { name: "Repositories of Rui Tavares" });
    await expect(dialog.getByRole("checkbox", { name: /^catalog/ })).toBeChecked();
    await dialog.getByRole("checkbox", { name: "All 30" }).check();
    await dialog.getByRole("checkbox", { name: /^claims/ }).uncheck();
    await expect(dialog).toContainText("Rui Tavares loses claims");
    await dialog.getByRole("radio", { name: /^Read Sees/ }).check();
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("Rui Tavares sees 29 repositories.")).toBeVisible();
    const changes: { path: string; body: { access: string[] } }[] = await fake("changes");
    expect(changes).toHaveLength(29);
    expect(changes.some(({ path }) => path.includes("/catalog/"))).toBe(false);
    expect(changes.filter(({ body }) => !body.access.length).map(({ path }) => path.split("/")[4])).toEqual(["claims"]);
  });

  test("a service account gets a token that is shown once, and loses it", async ({ page }) => {
    await page.goto(org("/service-accounts"));
    await page.getByRole("link", { name: "release-bot" }).click();
    await page.getByRole("button", { name: "Issue a token" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Issue token" }).click();
    await expect(dialog.getByLabel("Name", { exact: true })).toHaveAccessibleDescription(/Enter a name/);
    await dialog.getByLabel("Name", { exact: true }).fill("nightly");
    await dialog.getByLabel("In", { exact: true }).selectOption("app");
    await dialog.getByRole("button", { name: "Issue token" }).click();
    await expect(page.getByRole("dialog", { name: "Store the token nightly" })).toContainText("sntl_rt_");
    // It is told only once, so a stray key does not take it away.
    await page.keyboard.press("Escape");
    await expect(dialog).toContainText("sntl_rt_");
    await dialog.getByRole("button", { name: "I have stored it" }).click();
    await expect(page.getByText("sntl_rt_")).toHaveCount(0);
    await page.getByRole("button", { name: "Revoke nightly" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Revoke token" }).click();
    await expect(page.getByRole("row", { name: /nightly/ })).toContainText("Revoked");
    expect(page.url()).toContain(BOT);
  });

  test("a service account shows its repositories, and what it may do there is replaced", async ({ page, fake }) => {
    await page.goto(org(`/service-accounts/${BOT}`));
    await expect(page.getByRole("table", { name: "Repositories of release-bot" }).getByRole("row", { name: /app/ })).toContainText("Read and run");
    await page.getByRole("button", { name: "Give it a repository" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Repository", { exact: true }).selectOption("app");
    await expect(dialog.getByRole("radio", { name: /^Read and run/ })).toBeChecked();
    await dialog.getByRole("checkbox", { name: /set the repository's secrets/ }).check();
    await dialog.getByRole("button", { name: "Replace access" }).click();
    await expect(page.getByRole("table", { name: "Repositories of release-bot" }).getByRole("row", { name: /app/ })).toContainText("Read and run, set its secrets");
    expect((await fake("changes"))[0].body).toEqual({ access: ["read", "run", "secrets"] });
    await page.getByRole("button", { name: "Give it a repository" }).click();
    await dialog.getByLabel("Repository", { exact: true }).selectOption("app");
    await dialog.getByRole("radio", { name: /^None/ }).check();
    await expect(dialog.getByRole("checkbox")).toHaveCount(0);
    await dialog.getByRole("button", { name: "Replace access" }).click();
    await expect(page.getByText("None yet, so its tokens reach nothing.")).toBeVisible();
    expect((await fake("changes")).at(-1).body).toEqual({ access: [] });
  });

  test("a repository's limits: a typed 0 is refused, an empty field inherits, a shorter time says what it deletes", async ({ page, fake }) => {
    await page.goto(org("/storage"));
    await page.getByRole("link", { name: "Limits of app" }).click();
    const quota = page.getByLabel("Quota in GiB");
    await expect(quota).toHaveValue("50");
    await expect(page.getByRole("button", { name: "Save limits" })).toBeDisabled();
    await quota.fill("0");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(quota).toHaveAccessibleDescription(/The least is 0.001/);
    await expect(quota).toHaveValue("0");
    expect(await fake("changes")).toEqual([]);
    await quota.fill("25");
    await page.getByLabel("Keep logs", { exact: true }).fill("7");
    await expect(page.getByText("Logs older than 7 days are deleted for good, ten minutes after you have confirmed it.")).toBeVisible();
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(page.getByRole("dialog", { name: "Keep less for app?" })).toContainText(/GiB in \d+ runs/);
    expect(await fake("changes")).toEqual([]);
    await confirmed(page, "app", "Keep less");
    await expect(page.getByText(/The limits of app are saved\. What is too old goes from \d\d:\d\d on/)).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({ quota_bytes: 25 * 2 ** 30, log_retention_secs: 7 * 86_400, artifact_retention_secs: null, proof: { confirm: "app", password: "correct horse" } });
    const waiting = page.getByRole("list", { name: "Shorter times of app" });
    await expect(waiting).toContainText(/Logs will be kept 7 days\. What is older is deleted at \d\d:\d\d\./);
    await expect(page.getByLabel("Keep logs", { exact: true })).toHaveValue("");
    await waiting.getByRole("button", { name: "Call off" }).click();
    await expect(waiting).toHaveCount(0);
  });

  test("old logs are deleted after a preview, the typed name and the password, and can be called off", async ({ page, fake }) => {
    await page.goto(org("/storage"));
    const open = page.getByRole("button", { name: "Delete old logs or artifacts" });
    await open.click();
    const first = page.getByRole("dialog", { name: "Delete old logs or artifacts" });
    await expect(first.getByText(/GiB in \d+ runs/)).toBeVisible();
    await first.getByLabel("Older than, in days").fill("0");
    await expect(first.getByLabel("Older than, in days")).toHaveAccessibleDescription(/From 1 to 3650/);
    await expect(first.getByRole("button", { name: "Continue" })).toBeDisabled();
    await first.getByLabel("Older than, in days").fill("2000");
    await expect(first.getByText(/Nothing is that old/)).toBeVisible();
    await expect(first.getByRole("button", { name: "Continue" })).toBeDisabled();
    await first.getByLabel("Older than, in days").fill("60");
    await first.getByLabel("Repository", { exact: true }).selectOption("app");
    await expect(first.getByText("1.8 GiB in 35 runs")).toBeVisible();
    await first.getByRole("button", { name: "Continue" }).click();

    const last = page.getByRole("dialog", { name: "Delete 103 logs of app for good?" });
    const go = last.getByRole("button", { name: "Delete them for good" });
    await expect(last.getByLabel("Type app to confirm")).toBeFocused();
    await last.getByLabel("Your password").fill("correct horse");
    await last.getByLabel("Type app to confirm").fill("acme");
    await go.click();
    await expect(last.getByLabel("Type app to confirm")).toHaveAccessibleDescription(/exactly like that/);
    await last.getByLabel("Type app to confirm").fill("app");
    await last.getByLabel("Your password").fill("not it");
    await go.click();
    await expect(last.getByLabel("Your password")).toHaveAccessibleDescription(/not accepted/);
    await last.getByLabel("Your password").fill("correct horse");
    await go.click();
    await expect(page.getByText(/The logs of app are deleted from \d\d:\d\d on/)).toBeVisible();
    expect((await fake("changes")).at(-1).body).toMatchObject({ kind: "logs", repo: "app", proof: { confirm: "app", password: "correct horse" } });
    const list = page.getByRole("list", { name: "Clean-ups of acme" });
    await expect(list.getByRole("listitem").first()).toContainText(/Begins at/);
    await list.getByRole("button", { name: "Call off" }).click();
    await expect(list.getByRole("listitem").first()).toContainText("Called off, nothing was deleted");
  });

  test("storage that runs out is said on the first page", async ({ page, fake }) => {
    const storage = await (await page.request.get("/api/v1/tenants/acme/storage", { headers: { cookie: "__Host-sentinel_session=fake" } })).json();
    storage.thresholds.state = "soft";
    storage.notice = { threshold_percent: 80, used_bytes: 81 * 2 ** 30, limit_bytes: 100 * 2 ** 30, delivery: "in_app", notified_ms: Date.now() - 60_000 };
    await fake("office", { set: { storage } });
    await page.goto(org());
    await expect(main(page).getByText("Storage is running out", { exact: true })).toBeVisible();
    await expect(main(page).getByText("81 GiB of 100 GiB were used")).toBeVisible();
  });

  test("runner mode is turned on, off, and refused with what is missing", async ({ page, fake }) => {
    await fake("office", { set: { runner: { enabled: false, classes: ["sentinel-4vcpu-ubuntu-2404"], missing: ["administration"] } } });
    await page.goto(org("/runner"));
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "lacks permissions" })).toContainText("Administration (read and write)");
    await fake("office", { set: { runner: { enabled: false, classes: ["sentinel-4vcpu-ubuntu-2404"], missing: [] } } });
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByText("On", { exact: true })).toBeVisible();
    await expect(page.getByText("Not served, because GitHub does not call them private")).toBeVisible();
    await expect(page.getByText("runs-on: sentinel-4vcpu-ubuntu-2404")).toBeVisible();
    await page.getByRole("button", { name: "Turn off" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Turn off" }).click();
    await expect(page.getByText("Off", { exact: true })).toBeVisible();
  });
  test("jobs of GitHub Actions move with a pull request, those that deliver only when chosen", async ({ page, fake }) => {
    await page.goto(org("/runner?repo=app"));
    const jobs = page.getByRole("table", { name: "Jobs of the workflows of app" });
    await expect(jobs.getByRole("checkbox", { name: "Move test" })).toBeChecked();
    await expect(jobs.getByRole("checkbox", { name: "Move publish" })).not.toBeChecked();
    await expect(jobs.getByRole("row", { name: /publish/ })).toContainText("Seems to publish or deploy");
    await expect(jobs.getByRole("checkbox", { name: /macos/ })).toHaveCount(0);
    await expect(page.getByText("nightly.yml could not be read")).toBeVisible();
    await jobs.getByRole("checkbox", { name: "Move integration" }).uncheck();
    await page.getByRole("button", { name: "Show the change" }).click();
    await expect(page.getByRole("region", { name: "Change of .github/workflows/ci.yml" })).toContainText("+    runs-on: sentinel-4vcpu-ubuntu-2404");
    await page.getByRole("button", { name: "Open a pull request" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "Turn the runners on first" })).toBeVisible();
    await fake("office", { set: { runner: { enabled: true, classes: ["sentinel-4vcpu-ubuntu-2404"], missing: [] } } });
    await page.getByRole("button", { name: "Open a pull request" }).click();
    await expect(page.getByRole("link", { name: "Pull request #31" })).toHaveAttribute("href", "https://github.com/acme/app/pull/31");
    expect((await fake("changes")).at(-1).body.jobs).toEqual([{ workflow: ".github/workflows/ci.yml", job: "test" }]);
  });

  test("the activity names the run of GitHub that brought secrets, and which", async ({ page, fake }) => {
    const event = (seq: number, action: string, via: string, names: string[] | null, run: string | null) => ({ seq, at_ms: Date.now(), action, target: "imp_1", actor: "usr_1", via, client: null, details: { repository: "app", names, run } });
    await fake("office", { set: { activity: [event(3, "deliver_import", "actions_run", ["API_TOKEN"], "9001"), event(2, "open_import", "session", ["API_TOKEN", "EMPTY"], null), event(1, "end_import", "session", null, null)] } });
    await page.goto(org("/activity"));
    const came = page.getByRole("row", { name: /Secrets came from GitHub Actions/ });
    await expect(came).toContainText("app: API_TOKEN");
    await expect(came).toContainText("Run of GitHub Actions 9001");
    await expect(came).toContainText("Dana Okafor");
    await expect(page.getByRole("row", { name: /Opened an import of secrets/ })).toContainText("app: API_TOKEN, EMPTY");
    await expect(page.getByRole("row", { name: /Ended an import of secrets/ })).toBeVisible();
  });

  test("activity goes back page by page", async ({ page }) => {
    await page.goto(org("/activity"));
    await expect(page.getByRole("row")).toHaveCount(51);
    await expect(page.getByRole("row").filter({ hasText: "Somebody who has left" }).first()).toBeVisible();
    await page.getByRole("link", { name: "Older" }).click();
    await expect(page.getByRole("row")).toHaveCount(11);
    await expect(page.getByRole("link", { name: "Older" })).toHaveCount(0);
    await page.getByRole("link", { name: "Newest" }).click();
    await expect(page.getByRole("row")).toHaveCount(51);
  });
});

test("a platform administrator from outside gives a reason first", async ({ page, fake }) => {
  await fake("office", { platform: true, outside: true, proven: false });
  await page.goto(org("/members"));
  const remove = async () => {
    await page.getByRole("button", { name: "More about Rui Tavares" }).click();
    await page.getByRole("menuitem", { name: "Remove from acme" }).click();
  };
  await remove();
  const dialog = page.getByRole("alertdialog", { name: "Remove Rui Tavares from acme?" });
  await dialog.getByRole("button", { name: "Remove" }).click();
  await expect(dialog.getByRole("alert")).toHaveText("Give your reason first.");
  await expect(dialog.getByLabel("Your reason")).toBeFocused();
  expect(await fake("changes")).toEqual([]);
  await dialog.getByLabel("Your reason").fill("their account was taken over");
  await dialog.getByRole("button", { name: "Remove" }).click();
  const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
  await proof.getByLabel("Your password").fill("correct horse");
  await proof.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("row", { name: /Rui Tavares/ })).toHaveCount(0);
  expect((await fake("changes")).at(-1).body).toEqual({ reason: "their account was taken over" });
});

test("a platform administrator who is no member joins with a reason and a proof", async ({ page, fake }) => {
  await fake("office", { platform: true, outside: true, proven: false });
  await page.goto(org(""));
  await expect(page.getByText("You see it as a platform administrator, and are not a member.")).toBeVisible();
  await page.getByRole("button", { name: "Join acme" }).click();
  const dialog = page.getByRole("dialog", { name: "Join acme?" });
  await dialog.getByRole("button", { name: "Join", exact: true }).click();
  await expect(dialog.getByText("Give your reason first.")).toBeVisible();
  expect(await fake("changes")).toEqual([]);
  await dialog.getByLabel("Your reason").fill("I set it up");
  await dialog.getByRole("button", { name: "Join", exact: true }).click();
  const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
  await proof.getByLabel("Your password").fill("correct horse");
  await proof.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("You are an administrator here.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Join acme" })).toHaveCount(0);
  const made = (await fake("changes")).at(-1);
  expect(made.path).toMatch(/\/tenants\/acme\/members\/usr_1$/);
  expect(made.body).toEqual({ role: "admin", reason: "I set it up" });
});

test("a platform administrator who is a member is not offered to join", async ({ page, fake }) => {
  await fake("office", { platform: true, admin: true });
  await page.goto(org("/members"));
  await expect(page.getByRole("button", { name: "Add people" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Join/ })).toHaveCount(0);
});

test("nobody joins with the button where GitHub names the members", async ({ page, fake }) => {
  await fake("office", { platform: true, outside: true, set: { settings: { acme: { slug: "acme", kind: "organization", membership: "github", github_installation: true, created_ms: 1 } } } });
  await page.goto(org(""));
  await expect(page.getByText("You see it as a platform administrator, and are not a member.")).toBeVisible();
  await expect(page.getByRole("list", { name: "What is in acme" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Join acme" })).toHaveCount(0);
});
