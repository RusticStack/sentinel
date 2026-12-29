import { readdirSync } from "node:fs";
import path from "node:path";
import { INVITATION, VERIFICATION } from "../fake/account.ts";
import { attemptId, FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT } from "../fake/data.ts";
import { BOT, REMOTE_WORKER, RUI } from "../fake/office.ts";
import { UGLY } from "../fake/ugly.ts";
import { expect, type Fake, test } from "./base.ts";

const HOME = [
  "/",
  "/runs",
  `/runs/${FAILED}`,
  `/runs/${FAILED}/summary`,
  `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}&seq=25`,
  `/runs/${LIVE}`,
  `/runs/${LIVE}/summary`,
  `/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`,
  "/repositories/repo_app",
  "/account",
  "/setup/github/installed?setup_action=request",
  "/setup/github/created",
];
const OFFICE = [
  "/",
  "/queue",
  "/workers",
  `/workers/${REMOTE_WORKER}`,
  "/workers/add",
  "/history",
  "/history?repo=acme/app",
  "/history?repo=acme/app&job=test",
  "/history/failures?repo=acme/app",
  "/history/waits?repo=acme/app",
  `/history/compare?repo=acme/app&base=${attemptId(31)}&head=${FAILED_ATTEMPT}`,
  "/history/search?repo=acme/app&q=panicked",
  "/history/flaky?repo=acme/app",
  "/repositories",
  "/repositories/repo_app/insights",
  "/repositories/repo_app/settings",
  "/organizations",
  "/setup/github",
  ...["", "/members", `/members/${RUI}`, "/invitations", "/repositories", "/add-repositories", "/add-repositories/git", "/github", "/secrets", "/service-accounts", `/service-accounts/${BOT}`, "/storage", "/runner", "/activity"].map((section) => `/organizations/acme${section}`),
  ...["", "/applications", "/registration", "/pools", "/storage", "/servers", "/audit"].map((section) => `/platform${section}`),
];
const LONG = ["/", "/runs", "/queue", "/workers", "/repositories", ...Object.values(UGLY).flatMap((run) => [`/runs/${run}`, `/runs/${run}/summary`])];
const SIGNED_OUT = ["/login", "/register", "/forgot-password", `/verify-email#token=${VERIFICATION}`, `/invitations/accept#token=${INVITATION}`];

const WORLDS: { name: string; pages: string[]; signedIn?: false; prepare?: (fake: Fake) => Promise<unknown> }[] = [
  { name: "runs, repositories and the account", pages: HOME },
  { name: "working and administering", pages: OFFICE, prepare: (fake) => fake("office", { admin: true, platform: true }) },
  {
    name: "long logs, names and lists",
    pages: LONG,
    prepare: async (fake) => {
      await fake("ugly");
      await fake("services", { run: UGLY.exitCode, names: ["postgres", "redis"], ended: ["redis"] });
    },
  },
  { name: "somebody signed out", pages: SIGNED_OUT, signedIn: false, prepare: (fake) => fake("session", { signedIn: false }) },
  {
    name: "a deployment that nobody has set up",
    pages: ["/setup"],
    signedIn: false,
    prepare: async (fake) => {
      await fake("session", { signedIn: false });
      await fake("account", { setup: { open: true, mail_configured: true } });
    },
  },
];

// The server knows neither the width nor, at the first visit, the zone and the language of the reader.
test.use({ timezoneId: "Asia/Kolkata", locale: "de-DE" });

for (const viewport of [{ width: 390, height: 844 }, { width: 1440, height: 900 }]) {
  for (const { name, pages, signedIn = true, prepare } of WORLDS) {
    test.describe(() => {
      test.use({ viewport, signedIn });
      // A page that the browser draws otherwise than the server is an error of the page, which `pageErrors` collects.
      test(`server and browser draw the same at ${viewport.width}: ${name}`, async ({ page, fake }) => {
        test.setTimeout(180_000);
        await prepare?.(fake);
        for (const address of pages) {
          // Two addresses that differ in the hash alone are one document.
          const answer = await page.goto(address);
          expect(answer!.status(), address).toBe(200);
          expect(new URL(page.url()).pathname, "nothing else was opened").toBe(address.split(/[?#]/)[0]);
          await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
          // React has taken over everything that can be pressed, and every line of a log. What a job wrote in Markdown stays text.
          await expect.poll(() => page.evaluate(() => [...document.querySelectorAll("h1, a:not([rel~=nofollow]), button, input, [data-spot]")].filter((each) => !Object.keys(each).some((key) => key.startsWith("__react"))).map((each) => each.outerHTML.slice(0, 200))), { message: address }).toEqual([]);
        }
      });
    });
  }
}

test("no page is missing above", () => {
  const app = path.join(import.meta.dirname, "../../src/app");
  // The first are for development, the second only leads elsewhere.
  const left = /^\/design\/|\/sync$/;
  const routes = readdirSync(app, { recursive: true, encoding: "utf8" })
    .filter((file) => path.basename(file) === "page.tsx")
    .map((file) => `/${path.dirname(file).split(path.sep).filter((part) => part !== "." && !part.startsWith("(")).join("/")}`)
    .filter((route) => !left.test(route));
  const opened = WORLDS.flatMap(({ pages }) => pages.map((address) => address.split(/[?#]/)[0]!));
  // What has a name of its own is not the page of a thing with an id.
  const named = new Set(routes.filter((route) => !route.includes("[")));
  const missing = routes.filter((route) => {
    const like = new RegExp(`^${route.replace(/\/\[\[\.\.\.\w+\]\]/, "(/.+)?").replace(/\[\w+\]/g, "[^/]+")}$`);
    return !opened.some((address) => (named.has(route) ? address === route : !named.has(address) && like.test(address)));
  });
  expect(routes.length).toBeGreaterThan(40);
  expect(missing).toEqual([]);
});
