import { expect, test } from "./base.ts";

test("the feed shows the newest runs of every repository", async ({ page }) => {
  await page.goto("/");
  const rows = page.getByRole("table").getByRole("row");
  await expect(rows.nth(1)).toContainText("Waiting");
  await expect(rows.nth(1)).toContainText("acme/storefront-web");
  await expect(rows.nth(3)).toContainText("Pull request #128");
  await expect(rows.nth(3)).toContainText("Retry deliveries without starting a second run, by rui");
  await expect(page.getByRole("link", { name: "dana/dotfiles" })).toBeVisible();
  await page.getByRole("link", { name: "acme/app" }).nth(1).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Failed after");
});

test("a repository's runs can be searched and paged", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Repository").selectOption("acme/app");
  await page.getByLabel("Search by").selectOption("Pull request");
  await page.getByLabel("Name or number").fill("#128");
  await page.getByRole("button", { name: "Show runs" }).click();
  await expect(page.getByRole("heading", { name: "acme/app", level: 1 })).toBeVisible();
  await expect(page.getByRole("row")).toHaveCount(3);

  await page.getByRole("link", { name: "Clear" }).click();
  await expect(page.getByRole("heading", { name: "Runs", level: 1 })).toBeVisible();
  await page.getByLabel("Repository").selectOption("acme/app");
  await page.getByRole("button", { name: "Show runs" }).click();
  await expect(page.getByRole("row")).toHaveCount(21);
  await page.getByRole("link", { name: "Older runs" }).click();
  await expect(page.getByText("These are the oldest runs.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Newest runs" })).toBeVisible();
});

test("runs are found by branch and state across repositories, page by page", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Name or number").fill("main");
  await page.getByRole("combobox", { name: "State" }).selectOption("Passed");
  await page.getByRole("button", { name: "Show runs" }).click();
  await expect(page).toHaveURL(/state=passed/);
  await expect(page.getByRole("link", { name: "acme/storefront-web" })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "Failed" })).toHaveCount(0);
  await page.getByRole("link", { name: "Older runs" }).click();
  await expect(page).toHaveURL(/after=/);
  await expect(page.getByRole("combobox", { name: "State" })).toHaveValue("passed");
  await expect(page.getByText("These are the oldest runs.")).toBeVisible();
  await page.goto("/?state=failed&q=nowhere");
  await expect(page.getByText("No run matches.")).toBeVisible();
});

test("a search that cannot run explains itself at the field", async ({ page }) => {
  await page.goto("/?by=pr&q=12");
  const field = page.getByLabel("Name or number");
  await expect(field).toHaveAccessibleDescription("Choose a repository to search in.");
  await expect(field).toHaveAttribute("aria-invalid", "true");
});

test("a place in the list that the controller does not know is not found", async ({ page }) => {
  for (const address of ["/?after=made-up", "/?repo=acme/not-mine"]) {
    await page.goto(address);
    await expect(page.getByRole("heading", { name: "Nothing here that you can see" })).toBeVisible();
  }
});

test("a feed that could not be read is not an empty feed", async ({ page, fake }) => {
  await fake("break", { match: "/api/v1/runs?", times: 1 });
  await page.goto("/");
  await expect(page.getByText("Could not read your runs.")).toBeVisible();
  await expect(page.getByText(/No (runs|repositories) yet/)).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("row").nth(1)).toBeVisible();

  // The filter says so when it cannot offer every repository, and an empty list then proves nothing.
  await fake("break", { match: "/repos", times: 99 });
  await fake("empty");
  await page.goto("/");
  await expect(page.getByLabel("Repository")).toHaveAccessibleDescription("Some repositories could not be listed.");
  await expect(page.getByText("No repositories yet")).toHaveCount(0);
});

test("an empty feed says what to do next", async ({ page, fake }) => {
  await fake("empty");
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "No runs yet" })).toBeVisible();
  await fake("empty", { repositories: true });
  await page.reload();
  await expect(page.getByRole("heading", { name: "No repositories yet" })).toBeVisible();
});

test("shortcuts work outside fields and can be turned off", async ({ page }) => {
  await page.goto("/");
  const field = page.getByLabel("Name or number");
  // The first press may come before the page listens.
  await expect(async () => {
    await page.keyboard.press("/");
    await expect(field).toBeFocused({ timeout: 100 });
  }).toPass();
  await field.fill("");
  await page.keyboard.type("?/g r");
  await expect(field).toHaveValue("?/g r");
  await field.blur();
  await page.keyboard.press("?");
  const help = page.getByRole("dialog", { name: "Keyboard shortcuts" });
  await expect(help.getByText("Search runs")).toBeVisible();
  await help.getByLabel("Use single-key shortcuts").uncheck();
  await page.keyboard.press("Escape");
  await page.keyboard.press("?");
  await expect(help).toBeHidden();
});
