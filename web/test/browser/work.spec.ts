import { attemptId, FAILED, FAILED_ATTEMPT } from "../fake/data.ts";
import { expect, test } from "./base.ts";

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

test("every reason to wait and every state of a worker has words", async ({ page, fake }) => {
  await fake("office", { platform: true, everything: true });
  await page.goto("/queue");
  for (const words of ["is large enough", "200 GiB of scratch disk", "are offline: arm-1", "no worker is riscv64", "has the label gpu", "Linux in a microVM", "its organization has no worker", "its image is being looked up", "staging-database", "short of disk space"]) {
    await expect(page.getByRole("main").getByText(words).first()).toBeVisible();
  }
  await page.getByRole("region", { name: "Start by themselves" }).getByRole("listitem").click({ position: { x: 300, y: 4 } });
  for (const words of ["its concurrency group is full", "it starts next"]) await expect(page.getByRole("main").getByText(words)).toBeVisible();
  await page.goto("/workers");
  for (const name of ["unfit-1", "leaving-1", "capped-1", "older-1", "silent-1"]) {
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    await page.goBack();
  }
});
