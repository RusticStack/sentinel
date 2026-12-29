import { attemptId, FAILED, FAILED_ATTEMPT } from "../fake/data.ts";
import { expect, listening, test } from "./base.ts";

test("is it getting slower: the repository, its job, its phase, and the commit that did it", async ({ page, fake }) => {
  await fake("history");
  await page.goto("/history");
  await expect(page.locator("h1")).toHaveText(/^One of \d+ repositories is slower than the week before: app$/);
  await page.getByRole("link", { name: "acme/app", exact: true }).click();
  await expect(page.locator("h1")).toHaveText(/^acme\/app takes \d min[ \d s]*, 4\d s longer since \d+ [A-Z][a-z]{2}$/);
  await expect(page.locator("#main")).toContainText("s longer. The first to pass at the new length was Test every store against a full disk");
  await expect(page.getByRole("row", { name: /^build/ })).toContainText("About the same");
  await page.getByRole("link", { name: "test", exact: true }).click();
  await expect(page.locator("h1")).toHaveText(/^test of acme\/app takes 2 min 5\d s, 4\d s longer since/);
  await expect(page.getByRole("row", { name: /^Steps/ })).toContainText(/\+4\d s \(\+\d+%\)/);
  // The two around the change are chosen already.
  await page.getByRole("button", { name: "Compare the two" }).click();
  await expect(page.locator("h1")).toHaveText(/^test took .*, \d+ s longer than before$/);
  await expect(page.getByRole("link", { name: /^run #\d+$/ })).toHaveCount(2);
  await expect(page.getByRole("row").nth(1)).toContainText("Steps");
  await page.getByRole("link", { name: "Swap before and after" }).click();
  await expect(page.locator("h1")).toHaveText(/^test took .*, \d+ s shorter than before$/);
});

test("without a change the page says so, and a job that never passed has no length", async ({ page }) => {
  await page.goto("/history?repo=acme/app");
  await expect(page.locator("h1")).toHaveText(/^acme\/app takes .*, as long as before$/);
  await expect(page.getByRole("img", { name: /runs one after the other/ })).toBeVisible();
  await page.goto("/history?repo=acme/app&job=nothing");
  await expect(page.locator("h1")).toHaveText("nothing of acme/app has not passed in these runs");
  await expect(page.getByText("No run in this window has a finished attempt of nothing.")).toBeVisible();
});

test("a window is shown once it is chosen with a pointer, and with the keyboard once the form is sent", async ({ page }) => {
  await page.goto("/history?repo=acme/app");
  const runs = page.getByRole("combobox", { name: /runs/i });
  const [, other] = await runs.locator("option:not(:checked)").evaluateAll((all) => all.map((each) => (each as HTMLOptionElement).value));
  await runs.focus();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: "Show" })).toBeFocused();
  await runs.dispatchEvent("pointerdown");
  await runs.selectOption(other!);
  await expect(page).toHaveURL(new RegExp(`runs=${other}`));
});

test("what fails most often, and since which commit", async ({ page, fake }) => {
  await fake("history");
  // Without a repository in the address it is about the one that ran last.
  await page.goto("/history/failures");
  await expect(page).toHaveURL(/repo=acme(\/|%2F)/);
  await page.goto("/history/failures?repo=acme/app");
  await expect(page.locator("h1")).toHaveText(/^\d+ of the last \d+ runs failed, most often in test$/);
  const failing = page.getByRole("row", { name: /linking with/ });
  await expect(failing).toContainText(/Fails on main since #\d+ by/);
  await expect(failing).toContainText("Passed before in");
  await expect(page.getByRole("row", { name: /unused variable/ })).toContainText("Only in pull requests");
  await expect(page.getByRole("row", { name: /a retried delivery/ }).first()).toContainText("Comes and goes on main");
  await failing.getByRole("link", { name: /linking with/ }).click();
  await expect(page).toHaveURL(/\/runs\/run_[^/]+\?attempt=att_/);
});

test("how long jobs wait, the longest first", async ({ page, fake }) => {
  await fake("history");
  await page.goto("/history/waits?repo=acme/app");
  await expect(page.locator("h1")).toHaveText(/^Jobs of acme\/app wait .* for a worker, one in 20 longer than 1 min \d+ s$/);
  await expect(page.getByRole("img", { name: /^The longest wait of a job in each of/ })).toBeVisible();
  await expect(page.getByRole("row").nth(1)).toContainText("deploy");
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
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.locator("h1")).toHaveText("3 lines found in 1 run");
  await expect(page.getByRole("region", { name: "test in run #898" }).getByRole("link", { name: "run #898" })).toBeVisible();
  await fake("break", { match: "after=0", times: 1 });
  await page.getByRole("button", { name: "Search further back" }).click();
  await expect(page.getByText("The search could not go on.")).toBeVisible();
  await expect(page.locator("h1")).toHaveText("3 lines found in 1 run");
  await page.getByRole("button", { name: "Search further back" }).click();
  await expect(page.locator("h1")).toHaveText(/^6 lines found in/);
  await expect(page.getByText("2 logs could not be searched")).toBeVisible();
  await expect(page.getByRole("button", { name: "Search further back" })).toHaveCount(0);
  await page.getByRole("link", { name: /panicked at crates\/intake/ }).click();
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}\\?attempt=${FAILED_ATTEMPT}&seq=23`));
  await expect(page.getByRole("searchbox")).toHaveValue("panicked");
});

test("what is typed while the logs are searched stays in the field", async ({ page, fake }) => {
  await page.goto("/history/search?repo=acme/app");
  await listening(page);
  const field = page.getByRole("searchbox", { name: "Text" });
  await fake("slow", { match: "/logs/search", ms: 700 });
  await field.fill("panicked");
  await field.press("Enter");
  await field.fill("assertion");
  await expect(page.locator("h1")).toHaveText("3 lines found in 1 run");
  await expect(field).toHaveValue("assertion");
  await expect(field).toBeFocused();
  await field.press("Enter");
  await expect(page).toHaveURL(/q=assertion/);
  await field.fill("panicked again");
  await page.waitForTimeout(1000);
  await expect(field).toHaveValue("panicked again");
});

test("flaky tests are listed worst first, broken ones apart", async ({ page }) => {
  await page.goto("/history/flaky?repo=acme/app");
  await expect(page.locator("h1")).toHaveText("2 flaky tests in 14 days");
  await expect(page.getByRole("row").nth(1)).toContainText("a_retry_starts_one_run");
  await expect(page.getByRole("row").nth(1)).toContainText("9 of 80 commits");
  await expect(page.getByText("1 more test failed on every attempt, so it is broken rather than flaky.")).toBeVisible();
  // The repository stays while the reader goes from view to view.
  await page.getByRole("link", { name: "Log search" }).click();
  await expect(page.getByLabel("Repository")).toHaveValue("acme/app");
});

test("history that could not be read is a failure, not an empty history", async ({ page, fake }) => {
  for (const [address, match, what] of [
    // The sidebar reads eight of them, and would take the failure meant for the page.
    ["/history", "/repositories/summary?limit=100", "the repositories"],
    ["/history?repo=acme/app", "/runs?repository", "the runs of acme/app"],
    ["/history?repo=acme/app&job=test", "/durations", "the attempts of test"],
    ["/history/failures?repo=acme/app", "/runs?repository", "the runs of acme/app"],
    ["/history/waits?repo=acme/app", "/runs?repository", "the runs of acme/app"],
    ["/history/flaky?repo=acme/app", "/flakes", "the flaky tests of acme/app"],
    ["/history/search?repo=acme/app&q=x", "/logs/search", "the search results"],
  ]) {
    await fake("break", { match, times: 1 });
    await page.goto(address!);
    await expect(page.getByText(`Could not read ${what}.`)).toBeVisible();
  }
});

test("every reason to wait and every state of a worker has words", async ({ page, fake }) => {
  await fake("office", { platform: true, everything: true });
  await page.goto("/queue");
  for (const words of ["is large enough", "200 GiB of scratch disk", "are offline: arm-1", "no worker is riscv64", "has the label gpu", "Linux in a microVM", "its organization has no worker", "its image is being looked up", "staging-database", "short of disk space"]) {
    await expect(page.getByRole("main").getByText(words).first()).toBeVisible();
  }
  await expect(page.getByRole("main")).toContainText("it runs again in a moment. The worker was lost while the job ran.");
  await page.goto("/workers");
  for (const name of ["unfit-1", "leaving-1", "capped-1", "older-1", "silent-1"]) {
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    await page.goBack();
  }
});
