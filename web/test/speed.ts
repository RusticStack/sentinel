/**
 * How soon a page shows what it is for, in Chromium on the machine of the controller: `node test/speed.ts <config.json>`,
 * run by `crates/sentinel-api/tests/web_browser.rs` with a large store. The clock starts with the navigation, and stops
 * at the first frame that has a run, or a line of the log, in it.
 */
import { readFile } from "node:fs/promises";
import { chromium, type Page } from "@playwright/test";

const config: { origin: string; username: string; password: string; repository: string; run: string } = JSON.parse(await readFile(process.argv[2]!, "utf8"));
const TIMES = Number(process.env.TIMES ?? 20);
const ROW = "main li[data-run]";
const LINE = "main .log-row";
const NAMED = "main li a";
const TABLE = "main table a";
const PAGES: [address: string, name: string, there: string][] = [
  ["/", "/", ROW],
  ["/runs", "/runs", ROW],
  [`/repositories/${config.repository}`, "/repositories/{id}", ROW],
  [`/runs/${config.run}`, "/runs/{id}", LINE],
  ["/repositories", "/repositories", NAMED],
  ["/repositories?show=300", "/repositories?show=300", NAMED],
  ["/repositories?q=service-29", "/repositories?q=", NAMED],
  ["/organizations/acme", "/organizations/{name}", "main h1"],
  ["/organizations/acme/repositories", ".../repositories", TABLE],
  ["/organizations/acme/members", ".../members", TABLE],
];

const of = (values: number[], share: number) => Math.round(values.toSorted((a, b) => a - b)[Math.min(values.length - 1, Math.floor(values.length * share))]!);
const say = (name: string, values: number[]) => `${name} ${of(values, 0.5)} (${of(values, 0.95)})`;

/** Notes when `there` is first on the screen; what React still hides does not count. */
const watch = (page: Page, first: string) =>
  page.addInitScript((first) => {
    const look = () => {
      const { there } = window as unknown as { there?: string };
      const selector = there ?? first;
      if ([...document.querySelectorAll(selector)].some((each) => each.getClientRects().length)) Object.assign(window, { seen: performance.now() });
      else requestAnimationFrame(look);
    };
    Object.assign(window, { look });
    requestAnimationFrame(look);
  }, first);
const seen = async (page: Page) => (await page.waitForFunction(() => (window as unknown as { seen?: number }).seen, undefined, { timeout: 30_000 })).jsonValue() as Promise<number>;

const browser = await chromium.launch();
const signIn = await browser.newContext({ baseURL: config.origin });
{
  const page = await signIn.newPage();
  await page.goto("/runs");
  await page.getByLabel("User name").fill(config.username);
  await page.getByLabel("Password").fill(config.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.locator(ROW).first().waitFor();
}
const storageState = await signIn.storageState();

console.log(`Milliseconds, median (95th percentile) of ${TIMES}:`);
{
  const { members }: { members: { user: string; role: string; kind: string }[] } = await (await signIn.request.get("/api/v1/tenants/acme/members")).json();
  const admin = members.find(({ role, kind }) => role === "admin" && kind === "person");
  if (admin) PAGES.push([`/organizations/acme/members/${admin.user}`, ".../members/{user}", TABLE]);
}
for (const [address, name, there] of PAGES) {
  const first: number[] = [];
  const again: number[] = [];
  const answer: number[] = [];
  const whole: number[] = [];
  for (let i = 0; i <= TIMES; i++) {
    const context = await browser.newContext({ baseURL: config.origin, storageState });
    const page = await context.newPage();
    await watch(page, there);
    await page.goto(address);
    const cold = await seen(page);
    await page.waitForLoadState("load");
    await page.reload();
    const warm = await seen(page);
    const [began, ended] = await page.evaluate(() => {
      const [entry] = performance.getEntriesByType("navigation") as PerformanceNavigationTiming[];
      return [entry!.responseStart, entry!.responseEnd] as const;
    });
    await context.close();
    // The first one meets a server that has just started.
    if (!i) continue;
    first.push(cold);
    again.push(warm);
    answer.push(began);
    whole.push(ended);
  }
  console.log(`${name.padEnd(22)} ${[say("first visit", first), say("again", again), say("first byte", answer), say("last byte", whole)].join("  ")}`);
}

// From page to page, as a press does it.
{
  const page = await signIn.newPage();
  await watch(page, ROW);
  const press = async (from: string, link: string, there: string) => {
    await page.goto(from);
    await page.locator(link).first().waitFor();
    await page.waitForTimeout(500);
    await page.evaluate((there) => {
      Object.assign(window, { there, seen: undefined });
      addEventListener("pointerdown", () => Object.assign(window, { pressed: performance.now() }), { capture: true, once: true });
    }, there);
    await page.locator(link).first().hover();
    await page.mouse.down();
    await page.evaluate(() => (window as unknown as { look: () => void }).look());
    await page.mouse.up();
    const at = await seen(page);
    return at - (await page.evaluate(() => (window as unknown as { pressed: number }).pressed));
  };
  const opened: number[] = [];
  for (let i = 0; i <= TIMES; i++) opened.push(await press(`/repositories/${config.repository}`, `[data-run="${config.run}"] a`, LINE));
  console.log(`${"a press on a run".padEnd(20)} ${say("log", opened.slice(1))}`);
}

// What the pages are made of.
for (const at of ["/api/v1/me", "/api/v1/runs?limit=50", "/api/v1/runs?limit=50&include=failure", `/api/v1/runs/${config.run}`, "/api/v1/repositories/summary?limit=8", "/api/v1/repositories/summary?limit=100", "/api/v1/repositories/summary?order=standing&limit=8", "/api/v1/repositories/summary?order=standing&limit=100", "/api/v1/repositories/summary?order=standing&limit=100&q=service-29", "/api/v1/queue?tenant=acme", "/api/v1/workers?tenant=acme"]) {
  const took: number[] = [];
  let status = 0;
  for (let i = 0; i < TIMES; i++) {
    const before = performance.now();
    const response = await signIn.request.get(at);
    await response.body();
    status = response.status();
    took.push((performance.now() - before) * 10);
  }
  console.log(`${at.replace(config.run, "{id}").padEnd(66)} ${status} ${of(took, 0.5) / 10} (${of(took, 0.95) / 10})`);
}
await browser.close();
