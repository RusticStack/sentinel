import { expect, test } from "./base.ts";

test("the feed shows the newest runs of every repository", async ({ page }) => {
  await page.goto("/");
  const rows = page.getByRole("table").getByRole("row");
  await expect(rows.nth(1)).toContainText("Waiting");
  await expect(rows.nth(1)).toContainText("acme/storefront-web");
  await expect(rows.nth(3)).toContainText("Pull request #128");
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

test("a search that cannot run explains itself at the field", async ({ page }) => {
  await page.goto("/?by=ref&q=main");
  const field = page.getByLabel("Name or number");
  await expect(field).toHaveAccessibleDescription("Choose a repository to search in.");
  await expect(field).toHaveAttribute("aria-invalid", "true");
});

test("runs that could not be read are named, never left out in silence", async ({ page, fake }) => {
  await fake("break", { match: "/repos/infrastructure/runs", times: 9 });
  await page.goto("/");
  await expect(page.getByText("Some runs are missing.")).toBeVisible();
  await expect(page.getByText("did not answer for acme/infrastructure.")).toBeVisible();
  await expect(page.getByRole("row").nth(1)).toBeVisible();
});

test("a feed that could not be read is not an empty feed", async ({ page, fake }) => {
  await fake("break", { match: "/repos", times: 99 });
  await page.goto("/");
  await expect(page.getByText("Some runs are missing.")).toBeVisible();
  await expect(page.getByText(/No (runs|repositories) yet/)).toHaveCount(0);

  await fake("mend");
  await page.goto("/?repo=acme/app");
  await fake("break", { match: "/repos/app/runs", times: 1 });
  await page.reload();
  await expect(page.getByText("Could not read the runs of acme/app.")).toBeVisible();
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("row").nth(1)).toBeVisible();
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
