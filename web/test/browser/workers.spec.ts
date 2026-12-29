import { ARM_WORKER, DRAINING_WORKER, HIDDEN_WORKER, REMOTE_WORKER } from "../fake/office.ts";
import type { Page } from "@playwright/test";
import { expect, test } from "./base.ts";

/** An answer to one of the questions about a machine that is added. */
const question = (page: Page, about: "network" | "root", answer: "Yes" | "No") => page.getByRole("group", { name: about === "network" ? /use the network/ : /get root/ }).getByRole("radio", { name: new RegExp(`^${answer}`) });

test("workers are listed once with their state and load, and what no worker can run stands above them", async ({ page }) => {
  await page.goto("/workers");
  // acme and dana share the pool, so both organizations' answers have build-1.
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Your jobs use 16 of 32 cores, one worker is offline and one job has nowhere to run");
  await expect(page.getByRole("row", { name: /build-1/ })).toHaveCount(1);
  // 12 of its cores are taken: 4 of them by jobs that the reader is not to know of.
  await expect(page.getByRole("row", { name: /build-1/ })).toContainText("8 of 16");
  await expect(page.getByRole("row", { name: /arm-1/ })).toContainText("Offline");
  await expect(page.getByRole("list", { name: "Jobs that no worker can run" })).toContainText("No worker is large enough for 32 cores and 16 GiB of memory; the closest, build-1, has 16 cores and 64 GiB");
  await expect(page.getByRole("link", { name: "Add a worker" })).toHaveCount(0);
  await page.getByRole("link", { name: "build-2" }).click();
  await expect(page.locator("#main").getByText("Draining, 1 job left")).toBeVisible();
  // Its controls and limits are the platform's.
  await expect(page.getByRole("button", { name: "Take jobs again" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Limits" })).toHaveCount(0);
});

test("the overview and the page say the same number of cores", async ({ page, fake }) => {
  const numbers = async () => {
    const said = async (text: Promise<string | null>) => /([\d,]+) of ([\d,]+)/.exec((await text)!)!.slice(1).join(" of ");
    await page.goto("/workers");
    const title = await said(page.getByRole("heading", { level: 1 }).textContent());
    await page.goto("/");
    const crew = await said(page.getByRole("region", { name: "Workers" }).textContent());
    expect(crew).toBe(title);
    return title;
  };
  expect(await numbers()).toBe("16 of 32");
  // With one that cannot run jobs, one that holds more than its limit, one that drains and one that is away.
  await fake("office", { platform: true, everything: true });
  expect(await numbers()).toBe("40 of 124");
  await fake("ugly");
  await fake("office", { platform: true });
  await numbers();
});

test("a worker that lost several jobs says so, and an administrator lets it try again", async ({ page, fake }) => {
  await fake("office", { platform: true, everything: true });
  await page.goto("/workers");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("one is held off");
  await expect(page.getByRole("row", { name: /flaky-machine-1/ })).toContainText("Held off, lost several jobs");
  await page.getByRole("link", { name: "flaky-machine-1" }).click();
  await expect(page.locator("#main").getByText("It lost several jobs in a row")).toBeVisible();
  await expect(page.locator("#main")).toContainText(/It gets no job for another \d+ s, and then one job at a time until the steps of one start/);
  await expect(page.locator("#main").getByText("An image cannot be used")).toBeVisible();
  await expect(page.locator("#main").getByText(/registry\.example\.com\/library\/docker@sha256:/)).toBeVisible();
  await page.getByRole("button", { name: "Take jobs again" }).click();
  await expect(page.locator("#main").getByText("It lost several jobs in a row")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Drain" })).toBeVisible();
});

test("workers that could not be read are not missing workers", async ({ page, fake }) => {
  await fake("break", { match: "/workers", times: 99 });
  await page.goto("/workers");
  await expect(page.locator("#main").getByText("Could not read the workers of acme.")).toBeVisible();
  await expect(page.getByText("No worker is connected")).toHaveCount(0);
  await page.goto(`/workers/${REMOTE_WORKER}`);
  await expect(page.locator("#main").getByText("Could not read the workers of acme.")).toBeVisible();
});

test("forty workers stay a small page", async ({ page, fake }) => {
  await fake("ugly", { workers: 40 });
  await page.goto("/workers");
  await expect(page.getByRole("row")).toHaveCount(43);
  expect(await page.locator("*").count()).toBeLessThan(1500);
});

test("the list follows its workers without a reload", async ({ page, fake }) => {
  await page.goto("/workers");
  await expect(page.getByRole("row", { name: /build-1/ })).toContainText("0.2.0");
  await fake("calm", {});
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Your jobs use 0 of 32 cores");
  await expect(page.getByRole("row", { name: /arm-1/ })).toHaveCount(0);
});

test("the workers are about the chosen organization, and a platform administrator reads all of them", async ({ page, context, fake }) => {
  const choose = (value: string) => context.addCookies([{ name: "sentinel-scope", value, url: new URL(page.url()).origin }]);
  await page.goto("/workers");
  await choose("dana");
  for (const [address, title] of [["/workers", "Your jobs use 0 of 32 cores"], [`/workers/${REMOTE_WORKER}`, "build-1"]] as const) {
    await page.goto(address);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(title);
    await expect(page.locator("body")).not.toHaveText(/acme/, { useInnerText: true });
    await expect(page.locator("#main").getByText("test", { exact: true })).toHaveCount(0);
  }
  // Only acme uses this one: its address still leads to it.
  await page.goto(`/workers/${ARM_WORKER}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("arm-1");
  await fake("office", { platform: true });
  await page.goto("/workers");
  await expect(page.locator("#main")).toContainText("Administrator's view: every organization counts here.");
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/^\d+ of \d+ cores are busy/);
});

test("only a platform administrator learns that anybody else uses a worker", async ({ page, fake }) => {
  const telling = /other org|of others|shared|every organization|one organization|administrator's view|could start now|caches it holds/i;
  for (const address of ["/workers", `/workers/${REMOTE_WORKER}`]) {
    await page.goto(address);
    await expect(page.locator("#main").getByText("test", { exact: true }).first()).toBeVisible();
    await expect(page.locator("#main")).not.toContainText(telling);
  }
  await fake("office", { platform: true });
  await page.reload();
  await expect(page.locator("#main")).toContainText("Administrator's view: every organization counts here.");
  await expect(page.locator("#main")).toContainText("1 job of other organizations is not shown");
  await page.goto("/workers");
  await expect(page.locator("#main")).toContainText("Administrator's view: every organization counts here.");
});

test.describe("as a platform administrator", () => {
  test.beforeEach(({ fake }) => fake("office", { admin: true, platform: true }));

  test("a worker is drained and takes jobs again, from its page and from the list", async ({ page }) => {
    await page.goto(`/workers/${REMOTE_WORKER}`);
    await page.getByRole("button", { name: "Drain" }).click();
    await expect(page.getByText("build-1 takes no new jobs.")).toBeVisible();
    const [left] = (await page.locator("#main").getByText(/Draining, \d+ jobs? left/).first().innerText()).match(/Draining, \d+ jobs? left/)!;
    await page.getByRole("button", { name: "Take jobs again" }).click();
    await expect(page.getByRole("button", { name: "Drain" })).toBeVisible();
    await page.goto("/workers");
    await page.getByRole("button", { name: "Actions for build-1" }).click();
    await page.getByRole("menuitem", { name: "Drain" }).click();
    await expect(page.getByRole("row", { name: /build-1/ })).toContainText(left);
  });

  test("a machine where others have root is marked, and everybody who may use it sees that", async ({ page, fake }) => {
    await page.goto("/workers/add");
    await question(page, "network", "No").check();
    await expect(question(page, "root", "No")).toBeChecked();
    await question(page, "root", "Yes").check();
    await page.getByRole("button", { name: "Create command" }).click();
    await expect(page.getByText("Waiting for the machine.")).toBeVisible();
    expect((await fake("changes"))[0].body).toMatchObject({ exposed: true });
    await page.goto(`/workers/${REMOTE_WORKER}`);
    const root = page.getByRole("region", { name: "Other people can get root on this machine" });
    await root.getByRole("button", { name: "Change to yes" }).click();
    await expect(page.getByText("build-1 keeps nothing readable between jobs from now on.")).toBeVisible();
    await expect(root.getByRole("button", { name: "Change to no" })).toBeVisible();
    expect((await fake("changes")).at(-1)).toMatchObject({ method: "PUT", body: { exposed: true } });
    await page.goto("/workers");
    await expect(page.getByRole("row", { name: /build-1/ })).toContainText("Others can get root");
  });

  test("a refused drain says that nothing changed", async ({ page, fake }) => {
    await page.goto(`/workers/${DRAINING_WORKER}`);
    await fake("break", { match: "/undrain", status: 429, body: { code: "rate_limited", message: "controller busy; retry" } });
    await page.getByRole("button", { name: "Take jobs again" }).click();
    await expect(page.getByText("build-2 is still draining. The controller is busy.")).toBeVisible();
  });

  test("limits keep what was typed when they are refused", async ({ page, fake }) => {
    await page.goto(`/workers/${REMOTE_WORKER}`);
    const memory = page.getByLabel("Memory", { exact: true });
    await memory.fill("lots");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(memory).toBeFocused();
    await expect(memory).toHaveAccessibleDescription(/Enter a number/);
    expect(await fake("changes")).toEqual([]);
    await memory.fill("32");
    await page.getByLabel("Priority").fill("-5");
    await page.getByRole("button", { name: "Save limits" }).click();
    await expect(page.getByText("The limits of build-1 are saved.")).toBeVisible();
    expect((await fake("changes"))[0].body).toEqual({ cpu_millis: null, memory_bytes: 32 * 2 ** 30, disk_bytes: null, priority: -5 });
    await expect(page.getByRole("button", { name: "Save limits" })).toBeDisabled();
    await page.reload();
    await expect(memory).toHaveValue("32");
  });

  test("removing a worker says what it ends, and then what is left to do", async ({ page }) => {
    await page.goto(`/workers/${REMOTE_WORKER}`);
    await page.getByRole("button", { name: "Actions for build-1" }).click();
    await page.getByRole("menuitem", { name: "Remove" }).click();
    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toContainText("The 2 jobs it has are finished first. Then its identity is revoked for good");
    await dialog.getByRole("button", { name: "Remove worker" }).click();
    await expect(page.getByText("This worker is being removed")).toBeVisible();
    await expect(page.getByRole("button", { name: "Drain" })).toHaveCount(0);
  });

  test("an outdated machine shows how to upgrade it, and any machine what changes its network", async ({ page }) => {
    await page.goto(`/workers/${HIDDEN_WORKER}`);
    await expect(page.locator("#main").getByText("sudo sentinel-worker upgrade")).toBeVisible();
    await expect(page.locator("#main").getByText("can be seen by members of an organization that may use it")).toBeVisible();
    await page.goto(`/workers/${REMOTE_WORKER}`);
    await expect(page.getByRole("region", { name: "Network for jobs" })).toContainText("sudo sentinel-worker job-network egress --with-packages");
  });

  test("on a phone an option of a command stays whole", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`/workers/${REMOTE_WORKER}`);
    const lines = await page.getByRole("region", { name: "Network for jobs" }).locator("code").first().evaluate((code) => {
      const option = "--with-packages";
      const texts = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
      for (let node = texts.nextNode(); node; node = texts.nextNode()) {
        const at = node.textContent!.indexOf(option);
        if (at < 0) continue;
        const range = document.createRange();
        range.setStart(node, at);
        range.setEnd(node, at + option.length);
        return new Set([...range.getClientRects()].map(({ top }) => top)).size;
      }
    });
    expect(lines).toBe(1);
  });

  test("a machine is added with one command and followed to its first job", async ({ page, fake }) => {
    await fake("office", { proven: false });
    await page.goto("/workers");
    await page.getByRole("link", { name: "Add a worker" }).click();
    await page.getByLabel("Name").fill("build-9");
    // Both answers have a price, so there is none before somebody gives it.
    const create = page.getByRole("button", { name: "Create command" });
    await expect(create).toBeDisabled();
    await question(page, "network", "Yes").check();
    await create.click();
    const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
    await proof.getByLabel("Your password").fill("correct horse");
    await proof.getByRole("button", { name: "Confirm" }).click();
    const title = page.getByRole("heading", { level: 1 });
    await expect(title).toHaveText("Run this command on the machine");
    await expect(title).toBeFocused();
    await expect(page.getByRole("region", { name: "Command that adds the worker" })).toContainText("install --name build-9 --job-network egress --with-packages <<'EOF'");
    await expect(page.getByText("Waiting for the machine.")).toBeVisible();
    await page.getByText("I prefer files").click();
    await expect(page.getByRole("region", { name: "Commands for the files" })).toContainText("sudo sh install.sh install --name build-9 --job-network egress --with-packages < enrollment");
    // The secret is on the page only: not in its address, not kept, and gone once it is of no use.
    expect(page.url()).not.toContain("sntl_");
    expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).not.toContain("sntl_");
    await fake("office", { enroll: "installing" });
    await expect(title).toHaveText("The machine is installing the worker");
    await expect(page.getByText("sntl_")).toHaveCount(0);
    await fake("office", { enroll: "enrolled" });
    await expect(title).toHaveText("Waiting for build-9 to connect");
    await fake("office", { enroll: "unfit" });
    await expect(title).toHaveText("build-9 is connected, but cannot run jobs");
    await expect(page.locator("#main").getByText("systemctl status sentinel-worker")).toBeVisible();
    await fake("office", { enroll: "connected", tiny: true });
    await expect(title).toHaveText("build-9 is ready, but only for small jobs");
    const small = page.getByText("Jobs that name no cpu and memory ask for 2 cores and 4.0 GiB of memory. This machine offers 1 core and 2.0 GiB of memory.");
    await expect(small).toBeVisible();
    await expect(small).toContainText("resources: {cpu: 1, memory: 2048MiB}");
    await expect(page.getByText("It takes the next job that fits")).toBeVisible();
    await fake("office", { first: "running" });
    await expect(page.getByText("build of acme/app is running")).toBeVisible();
    await page.getByRole("link", { name: "Open worker" }).click();
    await expect(title).toHaveText("build-9");
    await expect(small).toBeVisible();
    await expect(page.getByRole("region", { name: "Network for jobs" })).toContainText("Allowed");
  });

  test("a machine that does not come within a minute gets help", async ({ page }) => {
    await page.clock.install();
    await page.goto("/workers/add");
    await question(page, "network", "No").check();
    await page.getByRole("button", { name: "Create command" }).click();
    await expect(page.getByText("Waiting for the machine.")).toBeVisible();
    await expect(page.getByText("Nothing has come from the machine yet.")).toHaveCount(0);
    await page.clock.runFor(65_000);
    await expect(page.getByText("Nothing has come from the machine yet.")).toBeVisible();
    await expect(page.getByText("the clock of the machine is wrong")).toBeVisible();
  });

  test("an unused command can be withdrawn, and one that expired is replaced", async ({ page, fake }) => {
    await page.goto("/workers/add");
    const create = async () => {
      await question(page, "network", "No").check();
      await page.getByRole("button", { name: "Create command" }).click();
      await expect(page.getByText("Waiting for the machine.")).toBeVisible();
    };
    await create();
    await page.getByRole("button", { name: "Withdraw" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("The command was withdrawn");
    // The first menu after the page was read again still brings its styles past the policy of the document.
    await page.getByRole("button", { name: /account menu$/ }).click();
    await expect(page.getByRole("menuitem", { name: "Sign out" })).toBeVisible();
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "New command" }).click();
    await create();
    await fake("office", { enroll: "expired" });
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("The command expired unused");
  });

  test("a job that waits for the network answers the question", async ({ page, fake }) => {
    await fake("office", { everything: true });
    await page.goto("/workers/add");
    await expect(question(page, "network", "Yes")).toBeChecked();
    await expect(page.getByRole("button", { name: "Create command" })).toBeEnabled();
  });

  test("the first worker brings its pool along", async ({ page, fake }) => {
    await fake("office", { set: { pools: [], workers: [], hosts: [] } });
    await page.goto("/workers");
    await expect(page.getByRole("heading", { level: 1 })).toContainText("No worker is connected, so nothing can run");
    await page.getByRole("link", { name: "Add a worker" }).click();
    await expect(page.getByText("It will run the jobs of acme and dana")).toBeVisible();
    await question(page, "network", "No").check();
    await page.getByRole("button", { name: "Create command" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Run this command on the machine");
    const paths = (await fake("changes")).map(({ path }: { path: string }) => path);
    expect(paths).toEqual(["/admin/pools", "/admin/pools/pool_default/grants/acme", "/admin/pools/pool_default/grants/dana", "/admin/worker-enrollments"]);
  });

  test("wrong options are shown even when they are folded away", async ({ page }) => {
    await page.goto("/workers/add");
    await question(page, "network", "No").check();
    await page.getByText("Limits, priority and expiry").click();
    await page.getByLabel("Priority").fill("900");
    await page.getByText("Limits, priority and expiry").click();
    await page.getByRole("button", { name: "Create command" }).click();
    await expect(page.getByLabel("Priority")).toBeFocused();
    await expect(page.getByLabel("Priority")).toHaveAccessibleDescription(/The most is 100/);
  });

  test("a controller that is not ready for workers says what to change", async ({ page, fake }) => {
    await fake("office", { set: { setup: { ready: false, problems: [{ code: "public_url", message: "set public_url to the controller's https:// address" }] } } });
    await page.goto("/workers/add");
    await expect(page.locator("#main").getByText("Set public_url to the controller's https:// address.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Create command" })).toHaveCount(0);
  });
});

test("adding workers is not there for anybody else", async ({ page }) => {
  expect((await page.goto("/workers/add"))!.status()).toBe(404);
  expect((await page.goto("/platform"))!.status()).toBe(404);
});
