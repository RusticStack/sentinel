import { attemptId, FAILED, FAILED_ATTEMPT } from "../fake/data.ts";
import { DRAINING_WORKER, HIDDEN_WORKER, REMOTE_WORKER } from "../fake/office.ts";
import { expect, test } from "./base.ts";

test("the queue says for every run why it waits, and what will not start by itself", async ({ page }) => {
  await page.goto("/queue");
  const row = page.getByRole("row", { name: /acme\/storefront-web/ });
  await expect(row).toContainText("no worker is large enough, the closest is 16 cores short");
  await expect(row).toContainText("2 jobs: waiting for other jobs of the run");
  await expect(page.getByText("6 jobs waiting in 3 runs.")).toBeVisible();
  await page.getByLabel("Organization").selectOption("dana");
  await page.getByRole("button", { name: "Show" }).click();
  await expect(page.getByText("Nothing is waiting.")).toBeVisible();
  await expect(page).toHaveURL(/org=dana/);
});

test("a queue that could not be read is named and the others are shown", async ({ page, fake }) => {
  // The sidebar reads the same queue.
  await fake("break", { match: "queue?tenant=dana", times: 99 });
  await page.goto("/queue");
  await expect(page.getByText("Could not read the queue of dana.")).toBeVisible();
  await expect(page.getByRole("row", { name: /acme\/app/ })).toBeVisible();
  await fake("mend");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("Could not read")).toHaveCount(0);

  await fake("break", { match: "/queue", times: 99 });
  await page.reload();
  await expect(page.getByText("Could not read the queue of acme.")).toBeVisible();
  await expect(page.getByText("Nothing is waiting.")).toHaveCount(0);
});

test("a pause is said", async ({ page, fake }) => {
  await fake("office", { set: { queue: { acme: { jobs: [], total: 0, paused: "disk_below_watermark" }, dana: { jobs: [], total: 0, paused: null } } } });
  await page.goto("/queue");
  await expect(page.getByText("No new work starts at the moment.")).toBeVisible();
  await expect(page.getByText("the controller is short of disk space")).toBeVisible();
});

test("job durations lead to one job, and two of its attempts to a comparison", async ({ page }) => {
  await page.goto("/history");
  await page.getByLabel("Repository").selectOption("acme/app");
  await page.getByRole("button", { name: "Show durations" }).click();
  await expect(page.getByText("1 attempt could not be read and is left out.")).toBeVisible();
  // Nothing was measured for it, which is not a duration of zero.
  await expect(page.getByRole("row", { name: /deploy-to-staging/ })).toContainText("—");
  await expect(page.getByRole("row", { name: /deploy-to-staging/ })).not.toContainText("0 ms");
  await page.getByRole("link", { name: "test", exact: true }).click();
  await page.getByRole("radio", { name: /^Before: / }).nth(2).check();
  await page.getByRole("button", { name: "Compare" }).click();
  await expect(page.getByRole("heading", { name: "Two attempts of test" })).toBeVisible();
  await expect(page.getByRole("row", { name: /^Steps/ })).toContainText("+21 s (+35%)");
  await page.getByRole("link", { name: "Swap before and after" }).click();
  await expect(page.getByRole("row", { name: /^Steps/ })).toContainText("−21 s (−26%)");
});

test("a comparison that cannot be made says why", async ({ page }) => {
  await page.goto(`/history/compare?repo=acme/app&base=${FAILED_ATTEMPT}&head=${FAILED_ATTEMPT}`);
  await expect(page.getByText("You chose the same attempt twice.")).toBeVisible();
  await page.goto(`/history/compare?repo=acme/app&base=${FAILED_ATTEMPT}&head=${attemptId(999)}`);
  await expect(page.getByText("is not in acme/app, or no longer exists")).toBeVisible();
});

test("a log search goes on, opens the line, and says what it could not read", async ({ page, fake }) => {
  await page.goto("/history/search?repo=acme/app");
  await page.getByLabel("Text").fill("panicked");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page.getByRole("heading", { name: "3 lines found" })).toBeVisible();
  await fake("break", { match: "after=0", times: 1 });
  await page.getByRole("button", { name: "Search further back" }).click();
  await expect(page.getByText("The search could not go on.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "3 lines found" })).toBeVisible();
  await page.getByRole("button", { name: "Search further back" }).click();
  await expect(page.getByRole("heading", { name: "6 lines found" })).toBeVisible();
  await expect(page.getByText("2 logs could not be searched")).toBeVisible();
  await expect(page.getByRole("button", { name: "Search further back" })).toHaveCount(0);
  await page.getByRole("link", { name: /panicked at crates\/intake/ }).click();
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}/logs/${FAILED_ATTEMPT}\\?seq=23`));
  await expect(page.getByRole("searchbox")).toHaveValue("panicked");
});

test("flaky tests are listed worst first, broken ones apart", async ({ page }) => {
  await page.goto("/history/flaky?repo=acme/app");
  await expect(page.getByRole("row").nth(1)).toContainText("a_retry_starts_one_run");
  await expect(page.getByRole("row").nth(1)).toContainText("11.3% (9 of 80 commits)");
  await expect(page.getByText("1 more test failed on every attempt.")).toBeVisible();
  // The repository stays while the reader goes from view to view.
  await page.getByRole("link", { name: "Log search" }).click();
  await expect(page.getByLabel("Repository")).toHaveValue("acme/app");
});

test("history that could not be read is a failure, not an empty history", async ({ page, fake }) => {
  for (const [address, match, what] of [
    ["/history?repo=acme/app", "/durations", "the job durations of acme/app"],
    ["/history/flaky?repo=acme/app", "/flakes", "the flaky tests of acme/app"],
    ["/history/search?repo=acme/app&q=x", "/logs/search", "the search results"],
  ]) {
    await fake("break", { match, times: 1 });
    await page.goto(address!);
    await expect(page.getByText(`Could not read ${what}.`)).toBeVisible();
  }
});

test("workers are listed once with their state and load", async ({ page }) => {
  await page.goto("/workers");
  await expect(page.getByRole("link", { name: "build-1" })).toHaveCount(1);
  await expect(page.getByRole("row", { name: /build-1/ })).toContainText("12 of 16 cores");
  await expect(page.getByRole("row", { name: /arm-1/ })).toContainText("Offline");
  await expect(page.getByRole("link", { name: "Add worker" })).toHaveCount(0);
  await page.getByRole("link", { name: "build-2" }).click();
  await expect(page.getByText("Draining")).toBeVisible();
  // Its controls and limits are the platform's.
  await expect(page.getByRole("button", { name: "Resume" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Limits" })).toHaveCount(0);
});

test("workers that could not be read are not missing workers", async ({ page, fake }) => {
  await fake("break", { match: "/workers", times: 99 });
  await page.goto("/workers");
  await expect(page.getByText("Could not read the workers of acme.")).toBeVisible();
  await expect(page.getByText("No workers yet")).toHaveCount(0);
  await page.goto(`/workers/${REMOTE_WORKER}`);
  await expect(page.getByText("Could not read the workers of acme.")).toBeVisible();
});

test.describe("as a platform administrator", () => {
  test.beforeEach(({ fake }) => fake("office", { admin: true, platform: true }));

  test("a worker is drained and resumed", async ({ page }) => {
    await page.goto(`/workers/${REMOTE_WORKER}`);
    await page.getByRole("button", { name: "Drain" }).click();
    await expect(page.getByText("build-1 takes no new jobs.")).toBeVisible();
    await expect(page.getByText("Draining")).toBeVisible();
    await page.getByRole("button", { name: "Resume" }).click();
    await expect(page.getByRole("button", { name: "Drain" })).toBeVisible();
  });

  test("a refused drain says that nothing changed", async ({ page, fake }) => {
    await page.goto(`/workers/${DRAINING_WORKER}`);
    await fake("break", { match: "/undrain", status: 429, body: { code: "rate_limited", message: "controller busy; retry" } });
    await page.getByRole("button", { name: "Resume" }).click();
    await expect(page.getByText("build-2 is still draining. The controller is busy.")).toBeVisible();
  });

  test("limits keep what was typed when they are refused", async ({ page, fake }) => {
    await page.goto(`/workers/${REMOTE_WORKER}`);
    const memory = page.getByLabel("Memory at most, GiB");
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
    await page.reload();
    await expect(memory).toHaveValue("32");
  });

  test("removing a worker says what it ends, and then what is left to do", async ({ page }) => {
    await page.goto(`/workers/${REMOTE_WORKER}`);
    await page.getByRole("button", { name: "Remove" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("The 3 jobs it has are finished first. Then its identity is revoked for good");
    await dialog.getByRole("button", { name: "Remove worker" }).click();
    await expect(page.getByText("This worker is being removed.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Drain" })).toHaveCount(0);
  });

  test("an outdated machine shows how to upgrade it", async ({ page }) => {
    await page.goto(`/workers/${HIDDEN_WORKER}`);
    await expect(page.getByText("sudo sentinel-worker upgrade")).toBeVisible();
    await expect(page.getByText("can be read by members of an organization that may use it")).toBeVisible();
  });

  test("a machine is added with one command and followed until it is ready", async ({ page, fake }) => {
    await fake("office", { proven: false });
    await page.goto("/workers");
    await page.getByRole("link", { name: "Add worker" }).click();
    await page.getByLabel("Name").fill("build-9");
    await page.getByRole("button", { name: "Create the command" }).click();
    const proof = page.getByRole("dialog", { name: "Confirm that it is you" });
    await proof.getByLabel("Your password").fill("correct horse");
    await proof.getByRole("button", { name: "Confirm" }).click();
    await expect(page.getByRole("heading", { name: "Run this on the machine" })).toBeFocused();
    await expect(page.getByRole("region", { name: "Command that adds the worker" })).toContainText("install --name build-9 <<'EOF'");
    await expect(page.getByText("Waiting for you to run the command")).toBeVisible();
    // The secret is on the page only: not in its address, and not in what the page would show again.
    expect(page.url()).not.toContain("sntl_");
    await fake("office", { enroll: "installing" });
    await expect(page.getByRole("main").getByText("Installing the worker")).toBeVisible();
    await fake("office", { enroll: "enrolled" });
    await expect(page.getByRole("main").getByText("Waiting for its first connection")).toBeVisible();
    await fake("office", { enroll: "connected" });
    await expect(page.getByText("build-9 is ready for jobs.")).toBeVisible();
    await expect(page.getByText("sntl_")).toHaveCount(0);
    await page.getByRole("link", { name: "Open build-9" }).click();
    await expect(page.getByRole("heading", { name: "build-9", level: 1 })).toBeVisible();
  });

  test("an unused command can be withdrawn, and one that expired is replaced", async ({ page, fake }) => {
    await page.goto("/workers/add");
    await page.getByRole("button", { name: "Create the command" }).click();
    await expect(page.getByRole("heading", { name: "Commands not used yet" })).toBeVisible();
    await page.getByRole("button", { name: /^Withdraw/ }).click();
    await expect(page.getByText("The command was withdrawn. No machine was added.")).toBeVisible();
    await page.getByRole("button", { name: "Create a new command" }).click();
    await page.getByRole("button", { name: "Create the command" }).click();
    await expect(page.getByText("Waiting for you to run the command")).toBeVisible();
    await fake("office", { enroll: "expired" });
    await expect(page.getByText("The command expired without being used.")).toBeVisible();
  });

  test("wrong options are shown even when they are folded away", async ({ page }) => {
    await page.goto("/workers/add");
    await page.getByText("Limits, priority and expiry").click();
    await page.getByLabel("Priority").fill("900");
    await page.getByText("Limits, priority and expiry").click();
    await page.getByRole("button", { name: "Create the command" }).click();
    await expect(page.getByLabel("Priority")).toBeFocused();
    await expect(page.getByLabel("Priority")).toHaveAccessibleDescription(/The most is 100/);
  });

  test("a controller that is not ready for workers says what to change", async ({ page, fake }) => {
    await fake("office", { set: { setup: { ready: false, problems: [{ code: "public_url", message: "set public_url to the controller's https:// address" }] } } });
    await page.goto("/workers/add");
    await expect(page.getByText("Set public_url to the controller's https:// address.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Create the command" })).toHaveCount(0);
  });
});

test("adding workers is not there for anybody else", async ({ page }) => {
  expect((await page.goto("/workers/add"))!.status()).toBe(404);
  expect((await page.goto("/platform"))!.status()).toBe(404);
});

test("every reason to wait and every state of a worker has words", async ({ page, fake }) => {
  await fake("office", { platform: true, everything: true });
  await page.goto("/queue");
  for (const words of ["is large enough", "enough scratch disk", "are offline", "processor architecture", "labels it asks for", "Linux in a microVM", "held back by policy", "staging-database", "short of disk space", "its concurrency group is full", "next to start"]) {
    await expect(page.getByRole("main").getByText(words).first()).toBeVisible();
  }
  await page.goto("/workers");
  for (const name of ["unfit-1", "leaving-1", "capped-1", "older-1", "silent-1"]) {
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    await page.goBack();
  }
});
