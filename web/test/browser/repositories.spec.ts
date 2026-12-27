import { expect, test } from "./base.ts";

const at = (rest = "") => `/organizations/acme/repositories${rest}`;
const ADD = "/organizations/acme/add-repositories";
const table = "table";

test("somebody who administers nothing reads a repository and changes nothing", async ({ page }) => {
  await page.goto(at("/app"));
  await expect(page.getByRole("heading", { name: "app", level: 1 })).toBeVisible();
  await expect(page.getByRole("row", { name: /Give the tests ten minutes/ })).toContainText("line 7: jobs.test: unknown key");
  for (const name of ["Change", "Remove", "Set access"]) await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
  expect((await page.goto(ADD))?.status()).toBe(404);
});

test("a repository says first whether its default branch is well", async ({ page }) => {
  await page.goto(at("/app"));
  const health = page.getByRole("region", { name: "How main does" });
  await expect(health.getByText("Running")).toBeVisible();
  await expect(health.getByText(/^Before it: Passed/)).toBeVisible();
  await expect(health.getByRole("img", { name: /of the last \d+ runs failed/ })).toBeVisible();
  await expect(health.getByText(/^usually /)).toBeVisible();
  expect((await health.boundingBox())!.y).toBeLessThan((await page.getByRole("heading", { name: "Pushes and pull requests" }).boundingBox())!.y);
});

test("what GitHub refused leads to why", async ({ page }) => {
  await page.goto(at());
  await expect(page.getByRole("row", { name: /storefront-web/ }).getByText(/^3 results and 1 event waiting for 9 min/)).toBeVisible();
  await page.getByRole("link", { name: "1 result refused in 24 hours" }).click();
  await expect(page).toHaveURL(/storefront-web#refused$/);
  await expect(page.locator("#refused")).toContainText(/GitHub refused a result 2 h ago, sentinel \/ test: Resource not accessible by integration\./);
  await expect(page.getByRole("list", { name: "Refused results" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "sentinel / test" })).toHaveAttribute("href", /^\/runs\/run_/);
});

test.describe("as an administrator", () => {
  test.beforeEach(({ fake }) => fake("office", { admin: true }));

  test("repositories from GitHub are chosen and added", async ({ page, fake }) => {
    await page.goto(at());
    await page.getByRole("link", { name: "Add repositories" }).click();
    await page.getByRole("checkbox", { name: /^docs/ }).check();
    await page.getByRole("checkbox", { name: /^widget/ }).check();
    // What is here already, and what GitHub has put away, cannot be chosen.
    await expect(page.getByRole("checkbox", { name: /attic|^app/ })).toHaveCount(0);
    await page.getByRole("button", { name: "Add 2 repositories" }).click();
    await expect(page.getByText("2 repositories are added.")).toBeVisible();
    await expect(page.getByRole(table).getByRole("link", { name: "widget", exact: true })).toBeVisible();
    expect((await fake("changes"))[0].body).toMatchObject({ repositories: [41_003, 41_004] });
  });

  test("a single one leads to its first pipeline, which becomes a pull request", async ({ page, fake }) => {
    await page.goto(ADD);
    await page.getByRole("checkbox", { name: /^docs/ }).check();
    await page.getByRole("button", { name: "Add 1 repository" }).click();
    await expect(page.getByRole("heading", { name: "docs", level: 1 })).toBeVisible();
    const text = page.getByLabel("Contents of .sentinel.yml");
    await expect(text).toHaveValue(/cargo test/);
    await text.fill("jobs: {}");
    await page.getByRole("button", { name: "Open a pull request" }).click();
    await expect(page.getByText(/the first key must be/)).toBeVisible();
    await page.getByLabel("Start with").selectOption("Any project");
    await expect(text).toHaveValue(/debian:stable-slim/);
    await page.getByRole("button", { name: "Open a pull request" }).click();
    await expect(page.getByRole("link", { name: "Pull request #12" })).toHaveAttribute("href", "https://github.com/acme/docs/pull/12");
    expect((await fake("changes")).at(-1).body.text).toContain("debian:stable-slim");
  });

  test("access opens on what somebody has, once the controller tells", async ({ page, fake }) => {
    const { office } = await import("../fake/office.ts");
    const { user } = office().members.acme!.find(({ display_name }) => display_name === "Rui Tavares")!;
    await fake("office", { set: { given: { app: [{ user, access: ["read", "run", "secrets"] }] } } });
    await page.goto(at("/app"));
    await expect(page.getByRole("table", { name: "Who was given access to app" }).getByRole("row", { name: /Rui Tavares/ })).toContainText("Read and run, set its secrets");
    await page.getByRole("button", { name: "Set access" }).click();
    const dialog = page.getByRole("dialog", { name: "Set access to app" });
    await dialog.getByLabel("Member").selectOption({ label: "Rui Tavares" });
    await expect(dialog.getByRole("radio", { name: /^Read and run/ })).toBeChecked();
    await expect(dialog.getByRole("checkbox")).toBeChecked();
  });

  test("an App that may not write leaves the commit to the person, on GitHub's page", async ({ page, fake }) => {
    const { sources } = await import("../fake/sources.ts");
    const all = sources(Date.now());
    const infrastructure = { ...all.pipelines.infrastructure!, network: false, pull_request: { allowed: false, missing: ["contents: write"] } };
    await fake("office", { admin: true, set: { sources: { ...all, pipelines: { infrastructure } } } });
    await page.goto(at("/infrastructure"));
    await expect(page.getByRole("button", { name: "Open a pull request" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Commit it on GitHub" })).toHaveAttribute("href", /new\/main\?filename=\.sentinel\.yml&value=schema%3A%201/);
    await expect(page.locator("#main").getByText("No worker allows its jobs the network yet, so this would wait.")).toBeVisible();
  });

  test("every repository of an account is added, now and later", async ({ page, fake }) => {
    await page.goto(ADD);
    await page.getByRole("switch", { name: /^Add every repository/ }).click();
    await expect(page.getByText("Every repository of acme is being added.")).toBeVisible();
    await expect(page.getByRole("switch")).toBeChecked();
    expect((await fake("changes"))[0].body).toEqual({ follow: true });
  });

  test("disconnecting an account says what stops", async ({ page }) => {
    await page.goto(ADD);
    await page.getByRole("button", { name: "Disconnect acme" }).click();
    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toContainText("Its 2 added repositories stop building at once.");
    await dialog.getByRole("button", { name: "Disconnect" }).click();
    await expect(page.getByText("acme is not connected to GitHub")).toBeVisible();
    await expect(page.getByRole("link", { name: "Connect GitHub" })).toBeVisible();
  });

  test("a repository on another Git server is added by its SSH address", async ({ page, fake }) => {
    await page.goto(ADD);
    await page.getByRole("link", { name: "Another Git server" }).click();
    await page.getByLabel("Address").fill("git@git.example.test:team/ledger.git");
    await expect(page.getByLabel("Name here")).toHaveValue("ledger");
    await page.getByRole("button", { name: "Add repository" }).click();
    await expect(page.getByLabel("Deploy key")).toHaveAccessibleDescription(/Paste the private key/);
    expect(await fake("changes")).toEqual([]);
    await page.getByLabel("Deploy key").fill("KEY");
    await page.getByLabel("Host key").fill("git.example.test ssh-ed25519 AAAA");
    await page.getByLabel("Runs start").selectOption({ label: "When the Git server reports a push" });
    await page.getByRole("button", { name: "Add repository" }).click();
    await expect(page.getByText(/SENTINEL_HOOK_SECRET=/)).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({
      name: "ledger",
      source: {
        remote: "ssh://git@git.example.test/team/ledger.git",
        credential: { kind: "ssh", private_key: "KEY\n" },
        trust: "git.example.test ssh-ed25519 AAAA\n",
        allowed_refs: ["refs/heads/*", "refs/tags/*"],
        pipeline_path: ".sentinel.yml",
      },
    });
    await page.getByRole("button", { name: "I have stored it" }).click();
    await expect(page.getByRole("heading", { name: "ledger", level: 1 })).toBeVisible();
  });

  test("a name that is taken is told at the field, and a new server needs a platform administrator", async ({ page }) => {
    await page.goto(ADD + "/git");
    await page.getByLabel("Address").fill("https://git.example.test/team/app.git");
    await page.getByRole("button", { name: "Add repository" }).click();
    await expect(page.getByLabel("Name here")).toHaveAccessibleDescription(/There is a repository with this name already/);
    await page.getByLabel("Address").fill("https://code.example.test/team/ledger.git");
    await page.getByRole("button", { name: "Add repository" }).click();
    await expect(page.getByText("A platform administrator has to allow this Git server first.")).toBeVisible();
    await expect(page.getByRole("button", { name: /^Allow it/ })).toHaveCount(0);
  });

  test("the source is changed under the version that was read", async ({ page, fake }) => {
    await page.goto(at("/app"));
    await page.getByRole("button", { name: "Change", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("May build").fill("main, release/*, tags/v*");
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("The source of app is changed.")).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({ version: 3, allowed_refs: ["refs/heads/main", "refs/heads/release/*", "refs/tags/v*"], pipeline_path: ".sentinel.yml", polling: null });
    await expect(page.getByText("main, release/*, tag v*")).toBeVisible();
  });

  test("one that cannot be read says so, and a removed one stays readable", async ({ page }) => {
    await page.goto(at("/storefront-web"));
    await expect(page.getByText("The last 3 tries failed: the server did not accept the deploy key.")).toBeVisible();
    await page.getByRole("button", { name: "Remove", exact: true }).click();
    await expect(page.getByRole("alertdialog")).toContainText("Its runs, secrets and settings stay.");
    await page.getByRole("alertdialog").getByRole("button", { name: "Remove" }).click();
    await expect(page.getByText("This repository was removed.")).toBeVisible();
    await page.getByRole("button", { name: "Connect again" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Connect" }).click();
    await expect(page.getByLabel("Deploy key")).toHaveAccessibleDescription(/Paste the private key/);
  });
});

test("a platform administrator allows a new Git server beside the ones that are allowed", async ({ page, fake }) => {
  await fake("office", { admin: true, platform: true });
  await page.goto(ADD + "/git");
  await page.getByLabel("Address").fill("https://code.example.test/team/ledger.git");
  await page.getByRole("button", { name: "Add repository" }).click();
  await page.getByRole("button", { name: "Allow it and add the repository" }).click();
  await expect(page.getByRole("heading", { name: "ledger", level: 1 })).toBeVisible();
  const allowed = (await fake("changes")).find(({ path }: { path: string }) => path.endsWith("/admin/settings"));
  expect(allowed.body).toEqual({ source_destinations: ["https://git.example.test", "ssh://git@git.example.test", "https://code.example.test"] });
});
