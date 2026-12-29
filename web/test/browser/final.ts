import type { Page } from "@playwright/test";

/** Goes through both dialogs before something final. The password is that of the fake controller. */
export async function confirmed(page: Page, name: string, action: string, password = "correct horse") {
  await page.getByRole("dialog").getByRole("button", { name: "Continue" }).click();
  const last = page.getByRole("dialog");
  await last.getByLabel(`Type ${name} to confirm`).fill(name);
  await last.getByLabel("Your password").fill(password);
  await last.getByRole("button", { name: action, exact: true }).click();
}
