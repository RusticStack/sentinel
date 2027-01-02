import { expect, test } from "./base.ts";
import { confirmed } from "./final.ts";

test.beforeEach(({ fake }) => fake("office", { admin: true, platform: true }));

test("an organization is suspended with a warning and reactivated", async ({ page }) => {
  await page.goto("/platform");
  const row = page.getByRole("row", { name: /northwind/ });
  await expect(row).toContainText("91 GiB of 100 GiB, nearly full");
  await expect(page.getByRole("row", { name: /research/ })).toContainText("no limit");
  await row.getByRole("button", { name: "More about northwind" }).click();
  await page.getByRole("menuitem", { name: "Suspend" }).click();
  const dialog = page.getByRole("dialog", { name: "Suspend northwind?" });
  await expect(dialog).toContainText("Its tokens and open invitations are revoked for good");
  await confirmed(page, "northwind", "Suspend");
  await expect(page.getByText("northwind is suspended: 2 jobs stopped, 3 tokens revoked.")).toBeVisible();
  await expect(page.getByRole("rowheader", { name: /^Suspended/ })).toBeVisible();
  await row.getByRole("button", { name: "More about northwind" }).click();
  await page.getByRole("menuitem", { name: "Reactivate" }).click();
  await expect(page.getByText("northwind is active again.")).toBeVisible();
});

test("what a change did is said once the page shows it, so that nothing moves under whoever goes on", async ({ page, fake }) => {
  await page.goto("/platform");
  const row = page.getByRole("row", { name: /northwind/ });
  await row.getByRole("button", { name: "More about northwind" }).click();
  await page.getByRole("menuitem", { name: "Suspend" }).click();
  await fake("slow", { match: "/admin/tenants?", ms: 1500 });
  await confirmed(page, "northwind", "Suspend");
  // The list stays while it is read again, however long that takes.
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.waitForTimeout(600);
  await expect(row).toBeVisible();
  await page.getByText("northwind is suspended").waitFor();
  // Among the suspended ones already, so a menu opened now stays open.
  expect(await row.getByRole("link", { name: "northwind" }).count()).toBe(0);
  await row.getByRole("button", { name: "More about northwind" }).click();
  await expect(page.getByRole("menuitem", { name: "Reactivate" })).toBeVisible({ timeout: 1000 });
});

test("a new organization leads to its members", async ({ page }) => {
  await page.goto("/platform");
  await page.getByRole("button", { name: "Create an organization" }).click();
  const dialog = page.getByRole("dialog");
  const create = dialog.getByRole("button", { name: "Create organization" });
  await dialog.getByLabel("Name").fill("acme");
  await create.click();
  await expect(dialog.getByLabel("Name")).toHaveAccessibleDescription(/This name is taken/);
  await dialog.getByLabel("Name").fill("contoso");
  await create.click();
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
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText("This is final.");
  await dialog.getByRole("button", { name: "Reject" }).click();
  await expect(page.getByText("Nobody is waiting")).toBeVisible();
});

test("an email domain joins an organization, and is taken away again", async ({ page, fake }) => {
  await page.goto("/platform/registration");
  const list = page.getByRole("list", { name: "Email domains" });
  await expect(list.getByRole("listitem")).toHaveCount(2);
  const form = page.getByRole("form", { name: "Add an email domain" });
  await form.getByLabel("Email domain").fill("@new.example");
  await form.getByRole("button", { name: "Add" }).click();
  await expect(form.getByLabel("Email domain")).toHaveAccessibleDescription(/only the part after the @/);
  await form.getByLabel("Email domain").fill("new.example");
  await form.getByLabel("Organization").fill("research");
  await form.getByRole("button", { name: "Add" }).click();
  await expect(list.getByRole("listitem")).toHaveCount(3);
  expect((await fake("changes")).at(-1).body).toEqual({ auto_join: ["example.test=acme", "partner.example", "new.example=research"] });
  await list.getByRole("button", { name: "Remove example.test" }).click();
  await page.getByRole("alertdialog", { name: "Remove example.test?" }).getByRole("button", { name: "Remove" }).click();
  await expect(list.getByRole("listitem")).toHaveCount(2);
  expect((await fake("changes")).at(-1).body).toEqual({ auto_join: ["partner.example", "new.example=research"] });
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

test("each organization of a pool gets a share that fits its smallest worker", async ({ page, fake }) => {
  await page.goto("/platform/pools");
  const row = page.getByRole("row", { name: /^spare/ });
  await row.getByRole("button", { name: "Change who may use spare" }).click();
  const dialog = page.getByRole("dialog", { name: "Who may use spare" });
  await dialog.getByLabel("Let another one use it").selectOption("acme");
  await dialog.getByRole("button", { name: "Allow" }).click();
  await dialog.getByRole("button", { name: "Give it a share of acme" }).click();
  const share = dialog.getByRole("form", { name: "Share of acme" });
  // The whole worker, until something else is typed.
  await expect(share.getByLabel("Cores")).toHaveValue("32");
  await share.getByLabel("Cores").fill("33");
  await share.getByRole("button", { name: "Save share" }).click();
  await expect(share.getByLabel("Cores")).toHaveAccessibleDescription("The most is 32.");
  await share.getByLabel("Cores").fill("20");
  await share.getByLabel("Memory").fill("64");
  await share.getByLabel("Disk").fill("100");
  await share.getByRole("button", { name: "Save share" }).click();
  await expect(share).toHaveCount(0);
  const users = dialog.getByRole("list", { name: "Organizations that may use spare" });
  await expect(users).toContainText("20 cores, 64 GiB, 100 GiB disk");
  expect((await fake("changes")).at(-1)).toMatchObject({ method: "PUT", body: { cpu_millis: 20_000, memory_bytes: 64 * 2 ** 30, disk_bytes: 100 * 2 ** 30 } });

  // The next one starts from what is left.
  await dialog.getByLabel("Let another one use it").selectOption("northwind");
  await expect(dialog.getByLabel("Cores")).toHaveValue("12");
  await dialog.getByRole("button", { name: "Allow" }).click();
  await expect(users.getByRole("listitem")).toHaveCount(2);
  await expect(dialog.getByText("All of it is given away.")).toBeVisible();

  // Taking a withdrawal back brings the share back too.
  await dialog.getByRole("button", { name: "Withdraw spare from acme" }).click();
  await expect(users.getByRole("listitem")).toHaveCount(1);
  // The offer lies beside the dialog and above it: it can be pressed, and the dialog stays.
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(users).toContainText("20 cores, 64 GiB, 100 GiB disk");
  await dialog.getByRole("button", { name: "Close" }).last().click();
  await expect(row).toContainText("northwind: 12 cores");
});

test("what one repository may use of a pool is changed, and switched off", async ({ page, fake }) => {
  await page.goto("/platform/pools");
  const row = page.getByRole("row", { name: /^default/ });
  await row.getByRole("button", { name: /^67%/ }).click();
  const dialog = page.getByRole("dialog", { name: "What one repository may use of default" });
  await dialog.getByLabel("At most").fill("0");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog.getByLabel("At most")).toHaveAccessibleDescription(/from 1 to 100/);
  await dialog.getByLabel("At most").fill("100");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(row.getByRole("button", { name: /^No bound/ })).toBeVisible();
  expect((await fake("changes")).at(-1)).toMatchObject({ method: "PUT", path: "/admin/pools/pool_shared/bound", body: { percent: 100 } });
});

test("a pool that several use is divided among all of them at once", async ({ page, fake }) => {
  await fake("ninety");
  await page.goto("/platform/pools");
  await page.getByRole("button", { name: "Change who may use default" }).click();
  const dialog = page.getByRole("dialog", { name: "Who may use default" });
  await dialog.getByRole("button", { name: "Divide into shares" }).click();
  const form = dialog.getByRole("form", { name: "Shares of default" });
  const acme = form.getByRole("group", { name: "acme" });
  // The smallest worker has 8 cores, for three.
  await expect(acme.getByLabel("Cores")).toHaveValue("2");
  await acme.getByLabel("Cores").fill("5");
  await form.getByRole("button", { name: "Divide" }).click();
  await expect(form.getByRole("alert")).toContainText("larger than the smallest worker");
  await acme.getByLabel("Cores").fill("4");
  await form.getByRole("button", { name: "Divide" }).click();
  await expect(dialog.getByRole("list", { name: "Organizations that may use default" })).toContainText("4 cores");
  const [made] = await fake("changes");
  expect(made).toMatchObject({ method: "PUT", path: "/admin/pools/pool_shared/shares" });
  expect(Object.keys(made.body.shares).sort()).toEqual(["acme", "dana", "northwind"]);
});

test("the audit says by name who did what to whom", async ({ page }) => {
  await page.goto("/platform/audit");
  const table = page.getByRole("table", { name: "Audit, newest first" });
  await expect(table.getByRole("row").filter({ hasText: "Mina Park" }).first()).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "acme" }).first()).toBeVisible();
  // What is gone keeps its ID.
  await expect(table.getByText("pool_gone").first()).toBeVisible();
});

test("a pool is created, given to an organization and withdrawn", async ({ page, fake }) => {
  await page.goto("/platform/pools");
  await page.getByRole("button", { name: "Create a pool" }).click();
  const creating = page.getByRole("dialog", { name: "Create a pool" });
  const name = creating.getByLabel("Name", { exact: true });
  await name.fill("default");
  await creating.getByRole("button", { name: "Create pool" }).click();
  await expect(name).toHaveAccessibleDescription(/There is a pool with this name already/);
  await name.fill("gpu");
  await creating.getByRole("button", { name: "Create pool" }).click();
  const row = page.getByRole("row", { name: /^gpu/ });
  await expect(row).toContainText("Nobody yet");
  await row.getByRole("button", { name: "Change who may use gpu" }).click();
  const dialog = page.getByRole("dialog", { name: "Who may use gpu" });
  await dialog.getByRole("button", { name: "Allow" }).click();
  await expect(dialog.getByLabel("Let another one use it")).toHaveAccessibleDescription(/Choose an organization/);
  await dialog.getByLabel("Let another one use it").selectOption("northwind");
  await dialog.getByRole("button", { name: "Allow" }).click();
  await dialog.getByRole("button", { name: "Withdraw gpu from northwind" }).click();
  await expect(dialog.getByText("Nobody yet")).toBeVisible();
  await dialog.getByRole("button", { name: "Close" }).last().click();

  await page.getByRole("radio", { name: /highest priority/ }).check();
  await page.getByRole("button", { name: "Save placement" }).click();
  await expect(page.getByText("Saved. The next job is placed this way.")).toBeVisible();
  expect((await fake("changes")).at(-1).body).toEqual({ placement_order: "priority" });
});

test("the organization for a pool is neither typed nor chosen until it is known which", async ({ page, fake }) => {
  await page.goto("/platform/pools");
  await fake("slow", { match: "/admin/tenants", ms: 1500 });
  await page.getByRole("button", { name: /^Change who may use/ }).first().click();
  const dialog = page.getByRole("dialog", { name: /^Who may use/ });
  await expect(dialog.getByText("Let another one use it")).toBeVisible();
  expect(await dialog.locator("input, select").count()).toBe(0);
  await expect(dialog.getByRole("button", { name: "Allow" })).toBeDisabled();
  await expect(dialog.getByRole("combobox", { name: "Let another one use it" })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Allow" })).toBeEnabled();
});

test("a backup by hand that worked does not hide that the schedule's fail", async ({ page, fake }) => {
  const HOUR = 3_600_000;
  const past = { last_success_ms: null, last_backup: null, last_failure_ms: null, last_failure: null };
  const scheduler = { target: "/mnt/backup/sentinel", interval_secs: 3000, keep: 24, running: false, stored_bytes: null, same_disk: false };
  await fake("office", {
    set: { backups: { configured: true, backups: [], scheduler: { ...scheduler, schedule: { ...past, last_failure_ms: Date.now() - 2 * HOUR, last_failure: "the disk is full" }, by_hand: { ...past, last_success_ms: Date.now() - HOUR } } } },
  });
  await page.goto("/platform/storage");
  await expect(page.getByText("The schedule's last backup failed")).toBeVisible();
  await expect(page.getByText("The disk is full.")).toBeVisible();
  await expect(page.getByText(/None of the schedule has worked since the controller started\./)).toBeVisible();
  await expect(page.getByText("The last backup by hand failed")).toHaveCount(0);
});

test("only what was changed of the limits is sent, after saying what goes", async ({ page, fake }) => {
  await page.goto("/platform/storage");
  const form = page.getByRole("form", { name: "Limits for everybody" });
  await form.getByLabel("Keep logs for").fill("3");
  await expect(form.getByText("Logs older than 3 days are deleted for good, ten minutes after you have confirmed it")).toBeVisible();
  await form.getByLabel("Refuse artifacts at").fill("70");
  await form.getByRole("button", { name: "Save limits" }).click();
  await expect(form.getByLabel("Warn at")).toHaveAccessibleDescription(/Warn before new artifacts are refused/);
  await form.getByLabel("Refuse artifacts at").fill("");
  await form.getByLabel("Each personal space", { exact: true }).selectOption({ label: "No limit" });
  await form.getByRole("button", { name: "Save limits" }).click();
  const dialog = page.getByRole("dialog", { name: "Keep less for everybody?" });
  await expect(dialog.getByRole("list", { name: "By organization" })).toBeVisible();
  expect(await fake("changes")).toEqual([]);
  await confirmed(page, "platform", "Keep less");
  await expect(page.getByText(/^Saved\. What is too old goes from \d\d:\d\d on/)).toBeVisible();
  expect((await fake("changes")).at(-1).body).toEqual({ storage: { personal_quota_bytes: 0, log_retention_secs: 259_200 }, proof: { confirm: "platform", password: "correct horse" } });
  await expect(form.getByRole("button", { name: "Save limits" })).toBeDisabled();
  await expect(form.getByLabel("Keep logs for")).toHaveValue("");
  const waiting = page.getByRole("list", { name: "Shorter times of everybody" });
  await expect(waiting).toContainText(/Logs will be kept 3 days\. What is older is deleted at \d\d:\d\d\./);
  await waiting.getByRole("button", { name: "Call off" }).click();
  await expect(page.getByText("Called off. The logs are kept as long as before.")).toBeVisible();
  await expect(waiting).toHaveCount(0);
});

test("Git servers and runner labels are added and removed one by one", async ({ page, fake }) => {
  await page.goto("/platform/servers");
  const servers = page.getByRole("list", { name: "Git servers" });
  await expect(servers).toBeVisible();
  const before = await servers.getByRole("listitem").count();
  const field = page.getByLabel("Add a server");
  const add = page.getByRole("form", { name: "Add a Git server" }).getByRole("button", { name: "Add" });
  await field.fill("https://code.example.test/team/app");
  await add.click();
  await expect(field).toHaveAccessibleDescription(/Leave out what comes after the server's name/);
  await field.fill("https://code.example.test");
  await add.click();
  await expect(servers.getByRole("listitem")).toHaveCount(before + 1);
  await servers.getByRole("button", { name: "Remove https://code.example.test" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Remove" }).click();
  await expect(servers.getByRole("listitem")).toHaveCount(before);

  await page.getByLabel("Cores").selectOption("16");
  await page.getByRole("button", { name: "Offer it" }).click();
  await expect(page.getByRole("list", { name: "Runner labels" })).toContainText("sentinel-16vcpu-ubuntu-2404");
  expect((await fake("changes")).at(-1).body.runners.classes.at(-1)).toBe("sentinel-16vcpu-ubuntu-2404");
});

test("one organization after the other is opened as fast as its link appears", async ({ page }) => {
  await page.goto("/platform/storage");
  await expect(page.getByRole("table", { name: "Organizations by what they take" })).toBeVisible();
  // By the page itself: a page follows the next so closely that parts of it are still on their way.
  const missing = await page.evaluate(async () => {
    const link = (name: string) => [...document.querySelectorAll<HTMLElement>("main a")].find((each) => each.textContent === name);
    for (let round = 0; round < 40; round++) {
      const name = round % 2 ? "All organizations" : "acme";
      const end = performance.now() + 10_000;
      while (!link(name) && performance.now() < end) await new Promise(requestAnimationFrame);
      if (!link(name)) return `${name}, round ${round}`;
      link(name)!.click();
    }
    return null;
  });
  expect(missing).toBeNull();
});

test("what takes the space is listed by organization, and each opens its repositories", async ({ page }) => {
  await page.goto("/platform/storage");
  const users = page.getByRole("table", { name: "Organizations by what they take" });
  await expect(users.getByRole("row").nth(1)).toContainText("research");
  await expect(page.getByText(/96 GiB, on another disk/)).toBeVisible();
  await users.getByRole("link", { name: "acme" }).click();
  await expect(page.getByRole("heading", { name: "Storage of acme" })).toBeVisible();
  const repositories = page.getByRole("table", { name: "Repositories of acme by what they take" });
  await expect(repositories.getByRole("row").nth(1)).toContainText(/app.*53 GiB.*40 GiB.*7(\.0)? GiB.*6\.2 GiB/);
  await page.getByRole("link", { name: "All organizations" }).click();
  await expect(users).toBeVisible();
});

test("a disk that will soon be full is said in time, on the first page of the platform too", async ({ page, fake }) => {
  await page.goto("/platform/storage");
  await expect(page.getByText(/At the present rate it is full in 41 days\./)).toBeVisible();
  await expect(page.getByRole("note")).toBeHidden();
  await fake("office", { full: 5 });
  await page.goto("/platform");
  const note = page.getByRole("note");
  await expect(note).toContainText("The controller's disk is full in 5 days at the present rate");
  await note.getByRole("link", { name: "See what takes the space" }).click();
  await expect(page.getByRole("heading", { name: "Storage and backups" })).toBeVisible();
  await expect(note).toContainText("Open an organization below");
});

test("a product key for Windows goes in with the password and shows only its last group", async ({ page }) => {
  await page.goto("/platform/windows");
  const main = page.locator("#main");
  await expect(main.getByText("Windows Server Datacenter, key ends in EEE12")).toBeVisible();
  await page.getByRole("button", { name: "Remove key" }).click();
  await confirmed(page, "windows", "Remove key");
  await expect(main.getByText("There is no key.")).toBeVisible();
  await page.getByRole("button", { name: "Enter key" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Edition").selectOption("ServerStandard");
  await dialog.getByLabel("Product key").fill("AAAAA-BBBBB");
  await dialog.getByRole("button", { name: "Continue" }).click();
  await expect(dialog.getByText("Enter five groups of five")).toBeVisible();
  await dialog.getByLabel("Product key").fill("AAAAA-BBBBB-CCCCC-DDDDD-FFF34");
  await confirmed(page, "windows", "Store key", "not it at all");
  await expect(dialog.getByText("That password was not accepted.")).toBeVisible();
  await dialog.getByLabel("Your password").fill("correct horse");
  await dialog.getByRole("button", { name: "Store key" }).click();
  await expect(main.getByText("Windows Server Standard, key ends in FFF34")).toBeVisible();
  await expect(main).not.toContainText("BBBBB");
});

test("a Windows image is activated once, with the password", async ({ page }) => {
  await page.goto("/platform/windows");
  const image = page.locator("#main").getByRole("listitem").filter({ hasText: "on build-1" });
  await expect(image).toContainText("Takes no jobs: it is an evaluation");
  await expect(page.locator("#main").getByRole("listitem").filter({ hasText: "on build-2" }).getByRole("button")).toHaveCount(0);
  await image.getByRole("button", { name: "Activate" }).click();
  await expect(page.getByRole("dialog")).toContainText("the key that ends in EEE12");
  await expect(page.getByRole("dialog")).toContainText("an image you build later needs another");
  await confirmed(page, "windows", "Activate");
  await expect(image).toContainText("Waits for the worker to be activated");
  await expect(image.getByRole("button")).toHaveCount(0);
});

test("a refused image asks for another activation by its name, and a kept copy goes on without one", async ({ page, fake }) => {
  const refused = (kept: boolean) => ({ state: "refused", reason: "Error: 0xC004C020", kept, service_error: false });
  const image = (n: number, kept: boolean) => ({ worker: `wrk_${n}`, worker_name: `build-${n}`, name: "server-2025", licence: refused(kept), refusal: "it is not activated", failed: null, said_ms: 1, activation: null });
  const key = { edition: "ServerDatacenter", ends_in: "EEE12", by: null, set_ms: 1 };
  await fake("office", { set: { windows: { editions: ["ServerDatacenter"], key, images: [image(1, false), image(2, true)] } } });
  await page.goto("/platform/windows");
  const row = (n: number) => page.locator("#main").getByRole("listitem").filter({ hasText: `on build-${n}` });
  await row(1).getByRole("button", { name: "Activate again" }).click();
  await expect(page.getByRole("dialog")).toContainText("This may use another activation of your key.");
  await confirmed(page, "windows", "Use another activation");
  await expect(row(1)).toContainText("Waits for the worker to be activated");
  expect((await fake("changes")).at(-1).body).toMatchObject({ another_activation: true });
  await row(2).getByRole("button", { name: "Go on" }).click();
  await expect(page.getByRole("dialog")).toContainText("uses no other activation");
  await confirmed(page, "windows", "Go on");
  await expect(row(2)).toContainText("Waits for the worker to be activated");
  expect((await fake("changes")).at(-1).body).not.toHaveProperty("another_activation");
});

test("after an error of Microsoft's service nobody is told that an activation was used, and a yes is still asked for", async ({ page, fake }) => {
  const licence = { state: "refused", reason: "Error: 0x87E10BC6", kept: false, service_error: true };
  const image = { worker: "wrk_1", worker_name: "build-1", name: "server-2025", licence, refusal: "it is not activated", failed: null, said_ms: 1, activation: null };
  const key = { edition: "ServerDatacenter", ends_in: "EEE12", by: null, set_ms: 1 };
  await fake("office", { set: { windows: { editions: ["ServerDatacenter"], key, images: [image] } } });
  await page.goto("/platform/windows");
  const row = page.locator("#main").getByRole("listitem").filter({ hasText: "on build-1" });
  await row.getByRole("button", { name: "Activate again" }).click();
  await expect(page.getByRole("dialog")).toContainText("no activation was granted");
  await expect(page.getByRole("dialog")).not.toContainText("another activation");
  await confirmed(page, "windows", "Ask Microsoft again");
  await expect(row).toContainText("Waits for the worker to be activated");
  expect((await fake("changes")).at(-1).body).toMatchObject({ another_activation: true });
});

test("storage, backups and the audit", async ({ page, fake }) => {
  await page.goto("/platform/storage");
  await expect(page.getByRole("meter", { name: "Disk of the controller" })).toHaveAttribute("aria-valuetext", /of 1\.8 TiB used$/);
  const made = page.getByRole("table", { name: "Backups, newest first" });
  await expect(made.getByText("by hand")).toHaveCount(1);
  await fake("office", { proven: false });
  await page.getByRole("button", { name: "Back up now" }).click();
  const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
  await proof.getByLabel("Password").fill("correct horse");
  await proof.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("The backup has started.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Backing up…" })).toBeVisible();
  await page.goto("/platform/audit");
  await expect(page.getByRole("row")).toHaveCount(51);
  await expect(page.getByRole("row", { name: /Acted as platform administrator/ }).first()).toContainText("covering for the administrator on leave");
});

for (const [section, match, what] of [
  ["", "/admin/tenants", "the organizations"],
  ["/applications", "/registrations", "the applications"],
  ["/registration", "/admin/policy", "the registration policy"],
  ["/pools", "/admin/pools", "the pools"],
  ["/storage", "/admin/storage", "the controller's disk"],
  ["/storage", "/admin/storage/usage", "what takes the space"],
  ["/storage?organization=acme", "/admin/storage/usage", "the storage of acme"],
  ["/storage", "/admin/backups", "the backups"],
  ["/storage", "/admin/settings", "the limits"],
  ["/servers", "/admin/settings", "the settings"],
  ["/windows", "/admin/windows", "the product key"],
  ["/updates", "/admin/updates", "the updates"],
  ["/audit", "/admin/audit", "the audit"],
] as const) {
  test(`the page that could not read ${what} says so`, async ({ page, fake }) => {
    await fake("break", { match, times: 9 });
    await page.goto(`/platform${section}`);
    await expect(page.locator("#main").getByText(`Could not read ${what}.`)).toBeVisible();
  });
}

test("fewer backups are kept after saying which go, the typed word and the password, more at once", async ({ page, fake }) => {
  await page.goto("/platform/storage");
  const form = page.getByRole("form", { name: "Backups" });
  await form.getByLabel("Keep the newest").fill("2");
  await expect(form.getByText("Older backups are deleted for good sooner than now")).toBeVisible();
  await form.getByRole("button", { name: "Save schedule" }).click();
  await expect(page.getByRole("dialog", { name: "Keep fewer backups?" })).toContainText("2 of 3 backups");
  expect(await fake("changes")).toEqual([]);
  await confirmed(page, "platform", "Keep fewer");
  await expect(page.getByText("Saved. It holds from now on.")).toBeVisible();
  expect((await fake("changes")).at(-1).body).toEqual({ backup: { keep: 2 }, proof: { confirm: "platform", password: "correct horse" } });
  await form.getByLabel("Keep the newest").fill("30");
  await form.getByRole("button", { name: "Save schedule" }).click();
  await expect.poll(async () => (await fake("changes")).at(-1).body).toEqual({ backup: { keep: 30 } });
});

test("backups made more often reach back less far, which asks like fewer of them", async ({ page, fake }) => {
  await page.goto("/platform/storage");
  const form = page.getByRole("form", { name: "Backups" });
  await form.getByLabel("Make one every").fill("1");
  await form.getByRole("button", { name: "Save schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Keep backups for less time?" });
  await expect(dialog).toContainText("Within 14 h, as new ones push out the old, this goes:");
  await expect(dialog).toContainText("3 of 3 backups");
  await expect(dialog).toContainText("Backups then reach back 14 h, now 3.5 days.");
  await confirmed(page, "platform", "Keep less");
  await expect(page.getByText("Saved. It holds from now on.")).toBeVisible();
  expect((await fake("changes")).at(-1).body).toEqual({ backup: { interval_secs: 3600 }, proof: { confirm: "platform", password: "correct horse" } });
});

const NEWEST = { version: "0.4.0", date: "2027-01-31", notes: "", published_ms: 1, page: null, is_newer: true, avoided: true };
const UPDATES = { installed: "0.3.0", mode: "tell", from_hour: 0, to_hour: 0, clock: "14:05", checked_ms: 1, check_error: null, checking: false, running: null, able: true, workers_follow: true, command: "sudo sentinel server update", workers_command: "sudo sentinel-worker upgrade" };
const workerAt = (name: string, state: string, detail: string | null = null) => ({ id: `wrk_${name}`, name, version: "0.2.0", state, detail, connected: true });

test("a release is installed after saying what happens, its version and the password", async ({ page, fake }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Sentinel 0.3.0 can be installed" }).click();
  await expect(page).toHaveURL(/\/platform\/updates$/);
  await expect(page.getByRole("region", { name: "Notes of 0.3.0" })).toContainText("A job starts while");
  await page.getByRole("button", { name: "Update now" }).click();
  await expect(page.getByRole("dialog", { name: "Update to Sentinel 0.3.0?" })).toContainText("the workers follow, one after another");
  expect((await fake("changes")).filter(({ method }: { method: string }) => method === "POST")).toEqual([]);
  await confirmed(page, "0.3.0", "Update");
  await expect(page.getByText("Sentinel 0.3.0 is being installed.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Update now" })).toHaveCount(0);
  expect((await fake("changes")).at(-1)).toMatchObject({ path: "/admin/updates/now", body: { proof: { confirm: "0.3.0", password: "correct horse" } } });
});

test("releases are installed by themselves in the chosen hours, or not looked for", async ({ page, fake }) => {
  await page.goto("/platform/updates");
  const form = page.getByRole("form", { name: "New releases" });
  await expect(form.getByRole("combobox")).toHaveCount(0);
  await form.getByRole("radio", { name: /^Install it by itself/ }).check();
  await expect(form.getByText("where it is 14:05")).toBeVisible();
  await form.getByLabel("From").selectOption("02:00");
  await form.getByLabel("To", { exact: true }).selectOption("05:00");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved. It holds from now on.")).toBeVisible();
  expect((await fake("changes")).at(-1).body).toEqual({ updates: { mode: "auto", from_hour: 2, to_hour: 5 } });
  await form.getByRole("radio", { name: /^Do not look/ }).check();
  await form.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("GitHub is not asked for releases.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Look now" })).toHaveCount(0);
  expect((await fake("changes")).at(-1).body).toEqual({ updates: { mode: "off" } });
});

test("a release that did not come up, and the worker that ended the series, say why", async ({ page, fake }) => {
  const last = { version: "0.4.0", phase: "failed", ended_ms: 1, message: "the service did not answer within 60 s" };
  const workersNow = [workerAt("one", "failed", "the disk is full"), workerAt("two", "waits"), workerAt("three", "by_hand")];
  await fake("office", { set: { updates: { ...UPDATES, newest: NEWEST, last, workers: workersNow } } });
  await page.goto("/platform/updates");
  await expect(page.getByText("Sentinel 0.4.0 did not come up, and the version before runs again")).toBeVisible();
  await expect(page.getByText("The service did not answer within 60 s.")).toBeVisible();
  await expect(page.getByText("it is installed only when you ask for it")).toBeVisible();
  const workers = page.getByRole("list", { name: "Workers and their versions" });
  await expect(workers.getByRole("listitem")).toHaveText([/one.*The update failed: the disk is full/, /two.*Waits for its turn/, /three.*Is upgraded by hand/]);
  await expect(page.getByText("sudo sentinel-worker upgrade")).toBeVisible();
  await page.getByRole("button", { name: "Update workers" }).click();
  await expect(workers.getByRole("listitem").first()).toContainText("Waits for its turn");
  await page.goto("/");
  await expect(page.getByRole("link", { name: "The update to Sentinel 0.4.0 failed" })).toBeVisible();
});

test("without the means to update itself the page has the command", async ({ page, fake }) => {
  await fake("office", { set: { updates: { ...UPDATES, able: false, workers_follow: false, newest: { ...NEWEST, avoided: false }, last: null, workers: [workerAt("one", "waits")] } } });
  await page.goto("/platform/updates");
  await expect(page.getByText("sudo sentinel server update")).toBeVisible();
  await expect(page.getByRole("button", { name: "Update now" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Update workers" })).toHaveCount(0);
  await expect(page.getByText("its workers are upgraded by hand")).toBeVisible();
});

test("an installation in containers is told how it is updated, and promised no button", async ({ page, fake }) => {
  const last = { version: "0.3.0", phase: "done", ended_ms: 1, message: "the web interface does not start" };
  await fake("office", { set: { updates: { ...UPDATES, able: false, command: null, newest: { ...NEWEST, avoided: false }, last, workers: [] } } });
  await page.goto("/");
  const told = page.getByRole("listitem").filter({ hasText: "Sentinel 0.4.0 can be installed" });
  await expect(told).toContainText("how this installation gets it");
  await told.getByRole("link").first().click();
  await expect(page.getByText("Sentinel 0.4.0 of 31 Jan 2027 is there")).toBeVisible();
  await expect(page.getByText("In containers, build the images from the new release's package")).toBeVisible();
  await expect(page.getByText("sudo sentinel server update")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Update now" })).toHaveCount(0);
  await expect(page.getByText("The web interface does not start.")).toBeVisible();
});

test("the newest release that is known has its day", async ({ page, fake }) => {
  await fake("office", { set: { updates: { ...UPDATES, newest: { ...NEWEST, version: "0.3.0", is_newer: false, avoided: false }, last: null, workers: [] } } });
  await page.goto("/platform/updates");
  await expect(page.getByText("There is no newer release than 0.3.0 of 31 Jan 2027.")).toBeVisible();
});

test("the service log has what went wrong, how often and since when", async ({ page, fake }) => {
  await page.goto("/platform/log");
  const table = page.getByRole("table", { name: "Warnings and errors, newest first" });
  await expect(table.getByRole("row", { name: /poll_failed/ })).toContainText("118, first");
  await expect(table.getByRole("row", { name: /github_app_credentials_unreadable/ })).toContainText("Error:");
  await fake("office", { set: { serviceLog: { started_ms: 1, most: 256, entries: [] } } });
  await page.reload();
  await expect(page.getByText("No warnings and no errors since then")).toBeVisible();
});
