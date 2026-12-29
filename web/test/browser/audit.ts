import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";

const RULES = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"];

/** What the page as it stands breaks of the accessibility rules, and whether it scrolls sideways. */
export async function audit(page: Page, name: string): Promise<string[]> {
  const width = page.viewportSize()!.width;
  // Playwright calls visible what is still fading in, and its colours are not those that anybody reads.
  // The bars of what runs are animations too, as long as that is expected to take.
  await page.waitForFunction(() => !document.getAnimations().some((each) => each.playState === "running" && Number(each.effect?.getComputedTiming().endTime) < 10_000));
  const { violations } = await new AxeBuilder({ page }).withTags(RULES).analyze();
  const found = violations.map(({ id, nodes }) => `${name} at ${width}: ${id}: ${nodes[0]!.html.slice(0, 200)}`);
  const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  return sideways > 0 ? [...found, `${name} at ${width}: scrolls sideways by ${sideways} px`] : found;
}
