import { BOT, NEWCOMER } from "../fake/office.ts";
import { expect, test } from "./base.ts";

const org = (section = "") => `/organizations/acme${section}`;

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

test("an organization is created, and a refused name is told at the field", async ({ page, fake }) => {
  await page.goto("/organizations");
  const name = page.getByLabel("Name");
  const create = page.getByRole("button", { name: "Create organization" });
  await name.fill("My Team");
  await create.click();
  await expect(name).toBeFocused();
  await expect(name).toHaveAccessibleDescription(/^Use lowercase letters, digits and hyphens/);
  await name.fill("my-team");
  await create.click();
  await expect(page.getByText("You may not create organizations here.")).toBeVisible();
  await expect(name).toHaveValue("my-team");
  await fake("office", { set: { policy: { registration: "closed", tenant_creation: "approved_users", installation_binding: "tenant_admins" } } });
  await name.fill("acme");
  await create.click();
  await expect(name).toHaveAccessibleDescription(/This name is taken/);
  await name.fill("my-team");
  await create.click();
  await expect(page.getByRole("heading", { name: "my-team", level: 1 })).toBeVisible();
});

test("the sync state shows what is behind", async ({ page }) => {
  await page.goto(org("/sync"));
  await expect(page.getByText("1 repository is more than a minute behind.")).toBeVisible();
  await expect(page.getByRole("row", { name: /storefront-web/ })).toContainText("3 waiting, the oldest for 9 min");
});

test.describe("as an administrator", () => {
  test.beforeEach(({ fake }) => fake("office", { admin: true }));

  test("every page that could not be read says so", async ({ page, fake }) => {
    for (const [section, match, what] of [
      ["/members", "/members", "the members of acme"],
      ["/invitations", "/invitations", "the invitations of acme"],
      ["/repositories", "/repos", "the repositories"],
      ["/service-accounts", "/members", "the service accounts"],
      ["/secrets", "/secrets", "the secrets"],
      ["/storage", "/storage", "the storage of acme"],
      ["/runner", "/runner-mode", "whether it is on"],
      ["/sync", "/sync", "the sync state of acme"],
      ["/activity", "/audit", "the activity of acme"],
    ] as const) {
      await fake("mend");
      await fake("break", { match, times: 9 });
      await page.goto(org(section));
      await expect(page.getByText(`Could not read ${what}.`)).toBeVisible();
    }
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
    await page.getByLabel("Name").fill("deploy-bot");
    await page.getByRole("button", { name: "Create service account" }).click();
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
    await expect(page.getByRole("row", { name: /New Person/ })).toBeVisible();
    await expect(adding).toBeHidden();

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
    await expect(page.getByRole("menuitem")).toHaveText(["Copy user ID"]);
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
    await expect(page.getByText("Whoever confirms an address at example.test joins as a reader.")).toBeVisible();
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

  test("access to a repository starts from nothing chosen", async ({ page, fake }) => {
    await page.goto(org("/repositories"));
    await page.getByRole("link", { name: "app", exact: true }).click();
    await expect(page.getByText("https://github.com/acme/app.git")).toBeVisible();
    for (const option of await page.getByRole("radio").all()) await expect(option).not.toBeChecked();
    await page.getByLabel("Member").selectOption({ label: "Rui Tavares" });
    await page.getByRole("button", { name: "Replace access" }).click();
    await expect(page.getByText("Choose what they may do.")).toBeVisible();
    expect(await fake("changes")).toEqual([]);
    await page.getByRole("radio", { name: /^Read and run/ }).check();
    await page.getByRole("checkbox", { name: /set the repository's secrets/ }).check();
    await page.getByRole("button", { name: "Replace access" }).click();
    await expect(page.getByText("Rui Tavares has the new access.")).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({ access: ["read", "run", "secrets"] });
  });

  test("a repository that is not connected, or no longer, says so", async ({ page }) => {
    await page.goto(org("/repositories/storefront-web"));
    await expect(page.getByText("This connection was revoked.")).toBeVisible();
    await page.goto(org("/repositories/infrastructure"));
    await expect(page.getByText("It is not connected to a Git server yet")).toBeVisible();
    await page.goto(org("/repositories"));
    await page.getByLabel("Name").fill("app");
    await page.getByRole("button", { name: "Add repository" }).click();
    await expect(page.getByLabel("Name")).toHaveAccessibleDescription(/There is a repository with this name already/);
  });

  test("a secret goes in and never comes out", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByLabel("Name", { exact: true }).fill("deploy_key");
    await expect(page.getByText("DEPLOY_KEY exists. This replaces its value")).toBeVisible();
    await page.getByLabel("Value", { exact: true }).fill("abc");
    await page.getByRole("button", { name: "Replace value" }).click();
    await expect(page.getByLabel("Value", { exact: true })).toHaveAccessibleDescription(/Use at least 4 characters/);
    await page.getByLabel("Value", { exact: true }).fill("line one\nline two\n");
    await page.getByRole("button", { name: "Replace value" }).click();
    await expect(page.getByText("DEPLOY_KEY is replaced.")).toBeVisible();
    const [change] = await fake("changes");
    expect(change.body).toEqual({ raw: "line one\nline two\n" });
    expect(change.headers["if-match"]).toBe("2");
    await expect(page.getByLabel("Value", { exact: true })).toHaveValue("");
    await expect(page.getByRole("row", { name: /DEPLOY_KEY/ }).first()).toContainText("3");
    expect(await page.content()).not.toContain("line one");
  });

  test("a secret that somebody else changed is not overwritten", async ({ page, fake }) => {
    await page.goto(org("/secrets?repo=app"));
    await fake("break", { match: "/secrets/DEPLOY_KEY", status: 409, body: { code: "conflict", message: "not allowed from the current state" } });
    await page.getByLabel("Name", { exact: true }).fill("DEPLOY_KEY");
    await page.getByLabel("Value", { exact: true }).fill("another value");
    await page.getByRole("button", { name: "Replace value" }).click();
    await expect(page.getByLabel("Name", { exact: true })).toHaveAccessibleDescription(/Somebody else changed this secret/);
    await expect(page.getByLabel("Value", { exact: true })).toHaveValue("another value");
  });

  test("deleting a secret says that its value is destroyed", async ({ page }) => {
    await page.goto(org("/secrets"));
    await page.getByRole("button", { name: "Delete NPM_TOKEN" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("Every version of its value is destroyed and cannot be brought back.");
    await dialog.getByRole("button", { name: "Delete secret" }).click();
    await expect(page.getByRole("row", { name: /NPM_TOKEN/ })).toContainText("Deleted. Its value is destroyed.");
  });

  test("a secret of the organization is allowed first and then connected", async ({ page }) => {
    await page.goto(org("/secrets?repo=app"));
    await page.getByLabel("Secret", { exact: true }).selectOption("REGISTRY_LOGIN");
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(page.getByLabel("Secret", { exact: true })).toHaveAccessibleDescription(/may not use this secret yet/);
    await page.getByRole("link", { name: "allow app to use it" }).click();
    await page.getByRole("button", { name: "Repositories that may use REGISTRY_LOGIN" }).click();
    const dialog = page.getByRole("dialog", { name: "Repositories that may use REGISTRY_LOGIN" });
    await dialog.getByRole("button", { name: "Allow app" }).click();
    await expect(dialog.getByRole("button", { name: "Take off app" })).toBeVisible();
    await dialog.getByRole("button", { name: "Close" }).click();
    await page.goto(org("/secrets?repo=app"));
    await page.getByLabel("Secret", { exact: true }).selectOption("REGISTRY_LOGIN");
    await page.getByLabel("Step").fill("push");
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(page.getByRole("textbox", { name: "Job" })).toHaveAccessibleDescription(/Name the job this step belongs to/);
    await page.getByRole("textbox", { name: "Job" }).fill("build");
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    const row = page.getByRole("row", { name: /REGISTRY_LOGIN/ });
    await expect(row).toContainText("the whole organization");
    await row.getByRole("button", { name: /^Disconnect/ }).click();
    await expect(row).toHaveCount(0);
  });

  test("a service account gets a token that is shown once, and loses it", async ({ page }) => {
    await page.goto(org("/service-accounts"));
    await page.getByRole("link", { name: "release-bot" }).click();
    await page.getByRole("button", { name: "Issue token" }).click();
    await expect(page.getByLabel("Name", { exact: true })).toHaveAccessibleDescription(/Enter a name/);
    await page.getByLabel("Name", { exact: true }).fill("nightly");
    await page.getByLabel("For", { exact: true }).selectOption("app");
    await page.getByRole("button", { name: "Issue token" }).click();
    const token = page.getByRole("dialog", { name: "Token for release-bot" });
    await expect(token).toContainText("sntl_rt_");
    await token.getByRole("checkbox").check();
    await token.getByRole("button", { name: "Done" }).click();
    await expect(page.getByText("sntl_rt_")).toHaveCount(0);
    await page.getByRole("button", { name: "Revoke nightly" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Revoke token" }).click();
    await expect(page.getByRole("row", { name: /nightly/ })).toContainText("(revoked)");
    expect(page.url()).toContain(BOT);
  });

  test("a repository's limits: a typed 0 is refused, an empty field inherits", async ({ page, fake }) => {
    await page.goto(org("/storage"));
    await page.getByRole("link", { name: "Change limits of app" }).click();
    const quota = page.getByLabel("Quota in GiB");
    await expect(quota).toHaveValue("50");
    await quota.fill("0");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(quota).toHaveAccessibleDescription(/The least is 0.001/);
    await expect(quota).toHaveValue("0");
    expect(await fake("changes")).toEqual([]);
    await quota.fill("25");
    await page.getByLabel("Keep logs, days").fill("7");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(page.getByText("The limits of app are saved.")).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({ quota_bytes: 25 * 2 ** 30, log_retention_secs: 7 * 86_400, artifact_retention_secs: null });
  });

  test("storage that runs out is said on the first page", async ({ page, fake }) => {
    const storage = await (await page.request.get("/api/v1/tenants/acme/storage", { headers: { cookie: "__Host-sentinel_session=fake" } })).json();
    storage.thresholds.state = "soft";
    storage.notice = { threshold_percent: 80, used_bytes: 81 * 2 ** 30, limit_bytes: 100 * 2 ** 30, delivery: "in_app", notified_ms: Date.now() - 60_000 };
    await fake("office", { set: { storage } });
    await page.goto(org());
    await expect(page.getByText("Storage is running out.")).toBeVisible();
    await expect(page.getByText("81 GiB of 100 GiB were used")).toBeVisible();
  });

  test("runner mode is turned on, off, and refused with what is missing", async ({ page, fake }) => {
    await fake("office", { set: { runner: { enabled: false, classes: ["sentinel-2x"], missing: ["administration"] } } });
    await page.goto(org("/runner"));
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "lacks permissions" })).toContainText("Administration (read and write)");
    await fake("office", { set: { runner: { enabled: false, classes: ["sentinel-2x"], missing: [] } } });
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByText("On", { exact: true })).toBeVisible();
    await expect(page.getByText("Not served, because GitHub does not call them private")).toBeVisible();
    await expect(page.getByText("runs-on: sentinel-2x")).toBeVisible();
    await page.getByRole("button", { name: "Turn off" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Turn off" }).click();
    await expect(page.getByText("Off", { exact: true })).toBeVisible();
  });

  test("activity goes back page by page", async ({ page }) => {
    await page.goto(org("/activity"));
    await expect(page.getByRole("row")).toHaveCount(51);
    await page.getByRole("link", { name: "Older" }).click();
    await expect(page.getByRole("row")).toHaveCount(11);
    await expect(page.getByText("These are the oldest.")).toBeVisible();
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
