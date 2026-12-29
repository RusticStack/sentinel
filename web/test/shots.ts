/**
 * Pictures of every page in both themes, for looking at: `node test/shots.ts <directory> [name pattern] [widths]` after
 * `pnpm build`. The browser tests judge behaviour; how it looks takes eyes.
 */
import { mkdir } from "node:fs/promises";
import path from "node:path";
import { chromium, type Page } from "@playwright/test";
import { FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT } from "./fake/data.ts";
import { UGLY } from "./fake/ugly.ts";
import { officeShots } from "./shots-office.ts";
import { accountShots } from "./shots-account.ts";
import { serving } from "./serving.ts";

const [out = "shots", only = "", widths = "390,1440"] = process.argv.slice(2);
const { origin, stop } = await serving();
const fake = (what: string, body: object = {}) => fetch(`${origin}/__fake/${what}`, { method: "POST", body: JSON.stringify(body) });

export interface Shot {
  path: string;
  before?: () => Promise<unknown>;
  then?: (page: Page) => Promise<unknown>;
  signedOut?: boolean;
  cookies?: Record<string, string>;
  /** The whole page rather than the first screen. */
  whole?: boolean;
}

const SHOTS: Record<string, Shot> = {
  login: { path: "/login?reason=ended", signedOut: true },
  "login-refused": {
    path: "/login",
    signedOut: true,
    then: async (page) => {
      await page.getByLabel("User name").fill("dana");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
    },
  },
  overview: { path: "/" },
  "first-steps": { path: "/", before: () => fake("office", { admin: true, platform: true }).then(() => fake("empty", { repositories: [], workers: 0 })) },
  "first-steps-organization": { path: "/", before: () => fake("office", { admin: true }).then(() => fake("empty", { repositories: ["infrastructure"], workers: 0 })) },
  "runs-news": {
    path: "/runs",
    then: async (page) => {
      // A pointer that moves before the list listens has not moved for it.
      await page.waitForFunction(() => Object.keys(document.querySelector("li[data-run]") ?? {}).some((key) => key.startsWith("__react")));
      const row = (await page.locator("main li[data-run]").first().boundingBox())!;
      await page.mouse.move(row.x + 80, row.y + 20);
      await page.mouse.move(row.x + 90, row.y + 22);
      await fake("arrive", { runs: 3 });
      await page.getByRole("button", { name: "3 new runs" }).waitFor();
    },
  },
  runs: { path: "/runs" },
  "runs-filtered": { path: "/runs?state=failed&event=push" },
  "runs-filter-open": {
    path: "/runs",
    then: async (page) => {
      await page.getByRole("button", { name: /^Branch/ }).click();
      await page.getByRole("option").first().waitFor();
    },
  },
  "runs-ugly": { path: "/runs", before: () => fake("ugly") },
  "runs-empty": { path: "/runs", before: () => fake("empty") },
  "runs-broken": { path: "/runs", before: () => fake("break", { match: "/api/v1/runs?", times: 99 }) },
  repositories: { path: "/repositories" },
  repository: { path: "/repositories/repo_app" },
  "repository-on-github": { path: "/repositories/repo_acme_docs", before: () => fake("ninety"), whole: true },
  "start-run": {
    path: "/repositories/repo_app",
    then: async (page) => {
      await page.getByRole("button", { name: "Start a run" }).click();
      await page.getByLabel("target").waitFor();
    },
  },
  "repository-insights": { path: "/repositories/repo_app/insights", before: () => fake("history"), whole: true },
  menu: { path: "/", then: (page) => page.getByRole("button", { name: /Menu|dana/ }).click() },
  "run-failed": { path: `/runs/${FAILED}`, whole: true },
  "run-cache-too-slow": { path: `/runs/${FAILED}/summary`, whole: true, before: () => fake("caches", { attempt: FAILED_ATTEMPT, caches: [{ name: "target", outcome: "hit", bytes: 9e9, publish: "too_slow" }, { name: "cargo", outcome: "hit", bytes: 734 << 20, publish: "sealed" }] }) },
  "run-live": { path: `/runs/${LIVE}`, whole: true },
  "run-asks": { path: `/runs/${LIVE}`, before: () => fake("approval", { rests: true }) },
  "run-asks-long": { path: `/runs/${LIVE}`, before: () => fake("approval", { ask: "Deploy_".repeat(28), not_author: true, secrets: [{ name: "DEPLOY_KEY", approval: "admins" }], inputs: [{ name: "target", value: "eu" }, { name: "note", value: "long_".repeat(200) }] }) },
  "run-refuse": { path: `/runs/${LIVE}`, before: () => fake("approval"), then: (page) => page.getByRole("button", { name: /^Refuse/ }).click() },
  "overview-asks": { path: "/", before: () => fake("approval", { rests: true }) },
  "run-files": {
    path: `/runs/${FAILED}/summary`,
    whole: true,
    then: async (page) => {
      await page.getByRole("button", { name: /^test-report/ }).click();
      await page.getByRole("button", { name: /view junit\/store/ }).click();
      await page.getByText("contents of").waitFor();
    },
  },
  "run-cancel": { path: `/runs/${LIVE}`, then: (page) => page.getByRole("button", { name: "Cancel run" }).click() },
  "run-details-broken": { path: `/runs/${FAILED}/summary`, whole: true, before: () => fake("break", { match: "/artifacts", times: 9 }) },
  "run-summary": { path: `/runs/${FAILED}/summary` },
  "run-on-github": { path: `/runs/${FAILED}/summary`, then: (page) => page.getByRole("region", { name: "Also on GitHub" }).scrollIntoViewIfNeeded() },
  "run-on-github-ugly": { path: `/runs/${UGLY.uneven}/summary`, before: () => fake("ugly"), then: (page) => page.getByRole("region", { name: "Also on GitHub" }).scrollIntoViewIfNeeded() },
  "run-live-summary": { path: `/runs/${LIVE}/summary` },
  "log-line": { path: `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}&seq=25&row=1` },
  "log-search": {
    path: `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`,
    then: async (page) => {
      await page.getByRole("searchbox").fill("case_01");
      await page.getByRole("searchbox").press("Enter");
    },
  },
  "log-groups": {
    path: `/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`,
    cookies: { "sentinel-log-times": "clock" },
    then: async (page) => {
      await fake("log", { attempt: LIVE_ATTEMPT, lines: ["::group::Install the packages", "one", "two", "::endgroup::", "::group::Build", "compiled", "::endgroup::", "done"] });
      await page.getByText("Install the packages").waitFor();
      await page.keyboard.press("z");
    },
  },
  "log-step": { path: `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}#step-unit%20tests`, then: (page) => page.locator(".log-head").nth(1).hover() },
  // On a phone the log has such a menu too.
  "run-more": { path: `/runs/${FAILED}`, then: (page) => page.getByRole("button", { name: "More", exact: true }).first().click() },
  "not-found": { path: "/runs/run_00000000-0000-0000-0000-000000000000" },
  ...officeShots(fake),
  ...accountShots(fake),
};

await mkdir(out, { recursive: true });
const browser = await chromium.launch();
try {
  for (const [name, shot] of Object.entries(SHOTS)) {
    if (only && !new RegExp(only).test(name)) continue;
    for (const theme of ["light", "dark"] as const) {
      for (const width of widths.split(",").map(Number)) {
        await fake("reset");
        await shot.before?.();
        const context = await browser.newContext({ viewport: { width, height: width === 390 ? 844 : Math.round(width / 1.6) }, colorScheme: theme });
        if (!shot.signedOut) await context.addCookies([{ name: "sentinel-scope", value: "*", url: "http://127.0.0.1" }, { name: "__Host-sentinel_session", value: "fake", url: "https://127.0.0.1", secure: true }]);
        for (const [name, value] of Object.entries(shot.cookies ?? {})) await context.addCookies([{ name, value: encodeURIComponent(value), url: origin }]);
        const page = await context.newPage();
        page.setDefaultTimeout(5000);
        // An event stream that the server ends is opened again.
        page.on("console", (message) => message.type() === "error" && !message.text().includes("ERR_INCOMPLETE_CHUNKED_ENCODING") && console.log(name, theme, width, message.text()));
        page.on("pageerror", (error) => console.log(name, theme, width, error.message));
        await page.goto(origin + shot.path);
        await page.waitForTimeout(500);
        // One page that has changed must not keep the others from being looked at.
        await shot.then?.(page).catch((error: Error) => {
          console.log(name, theme, width, error.message);
          process.exitCode = 1;
        });
        await page.waitForTimeout(400);
        const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (sideways > 0) console.log(name, theme, width, `scrolls sideways by ${sideways} px`);
        // What is fixed to the window is as high as the window, also in a picture of the whole page.
        if (shot.whole) await page.setViewportSize({ width, height: await page.evaluate(() => Math.max(innerHeight, document.documentElement.scrollHeight)) });
        await page.screenshot({ path: path.join(out, `${name}-${theme}-${width}.png`), fullPage: shot.whole });
        await context.close();
      }
    }
  }
} finally {
  await browser.close();
  stop();
}
