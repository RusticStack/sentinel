/**
 * The first hour, walked by somebody who only clicks what the page says is next: run by
 * `crates/sentinel-api/tests/first_hour.rs`, which starts an empty controller and answers for GitHub. PICTURES=dir keeps a
 * picture of every page on the way. Clicks here are counted, those on GitHub's own pages apart.
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import path from "node:path";
import { createInterface } from "node:readline";
import { createServer } from "node:tls";
import { chromium, expect, type Locator } from "@playwright/test";
import { serving } from "./serving.ts";

const config: { host: string; api: string; github: string; token: string; port: number; dir: string } = JSON.parse(process.argv[2]!);
const PASSWORD = "correct horse battery staple";
const CI = "name: ci\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
/** Lets something happen on GitHub. */
async function outside(what: object): Promise<unknown> {
  console.log(`> ${JSON.stringify(what)}`);
  return JSON.parse(String((await lines.next()).value));
}

/** TLS in front of a plain port, as the names a browser is sent to need it. */
const cert = { key: path.join(config.dir, "tls.key"), cert: path.join(config.dir, "tls.crt") };
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test", "-keyout", cert.key, "-out", cert.cert], { stdio: "ignore" });
const secure = (to: number) =>
  new Promise<number>((resolve) => {
    const server = createServer({ key: readFileSync(cert.key), cert: readFileSync(cert.cert) }, (socket) => {
      const upstream: Socket = connect(to, "127.0.0.1");
      for (const [one, other] of [[socket, upstream], [upstream, socket]] as const) {
        one.pipe(other);
        one.on("error", () => other.destroy()).on("close", () => other.destroy());
      }
    });
    server.listen(0, "127.0.0.1", () => resolve((server.address() as { port: number }).port)).unref();
  });

const web = await serving(config.port, { SENTINEL_API: config.api });
const [here, github] = [await secure(config.port), await secure(Number(new URL(config.github).port))];
const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP ${config.host} 127.0.0.1:${here},MAP github.com 127.0.0.1:${github}`] });
const context = await browser.newContext({ baseURL: `https://${config.host}`, ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
const errors: string[] = [];
context.on("weberror", (error) => errors.push(error.error().message));
const page = await context.newPage();
page.setDefaultTimeout(15_000);
expect.configure({ timeout: 15_000 });

let [clicks, there, pictures, settings] = [0, 0, 0, ""];
async function press(name: string | RegExp, of: { getByRole: Locator["getByRole"] } = page) {
  clicks++;
  await of.getByRole("button", { name }).or(of.getByRole("link", { name })).first().click();
}
async function onGithub(id: string) {
  there++;
  await page.locator(id).click();
}
async function look(name: string) {
  await page.waitForTimeout(400);
  if (process.env.PICTURES) await page.screenshot({ path: path.join(process.env.PICTURES, `${String(++pictures).padStart(2, "0")}-${name}.png`), fullPage: true });
  if (process.env.TEXTS) console.log(`--- ${name} (${clicks} clicks, ${there} on GitHub) ${page.url()}\n${(await page.locator("#main").or(page.locator("body")).last().innerText()).replace(/\n+/g, "\n")}`);
}
const step = async (name: string, work: () => Promise<unknown>) => {
  const before = clicks;
  await work();
  console.log(`ok: ${name} (${clicks - before} clicks)`);
};

let failed = false;
try {
  await outside({ do: "repository", id: 91, owner: "acme-gh", name: "ledger", files: { "Cargo.toml": "[package]\n", "src/lib.rs": "", ".github/workflows/ci.yml": CI } });

  await step("the first account and its organization", async () => {
    await page.goto("/");
    await look("setup");
    await page.getByLabel("Setup token").fill(config.token);
    await press("Next");
    await page.getByLabel("Email address").fill("root@example.invalid");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await press("Next");
    await look("setup-3");
    await press("Next");
    await page.getByLabel("First organization").fill("acme");
    await look("setup-4");
    await press("Next");
    await look("setup-5");
    await press("Next");
    await look("setup-6");
    await press("Create all of this");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Protect your account");
    await press("Not now");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Sentinel is ready");
    await look("ready");
    await press("Go to the overview");
    await expect(page.getByRole("heading", { name: "Three steps to the first run" })).toBeVisible();
    await look("overview");
  });

  await step("a GitHub App, made and installed", async () => {
    await press(/Connect GitHub/, page.locator("main"));
    await expect(page.getByLabel("Organization on GitHub")).toBeVisible();
    await look("github-app");
    await page.getByLabel("Organization on GitHub").fill("acme-gh");
    await press("Create on GitHub");
    await expect(page.locator("#create-app")).toBeVisible();
    await onGithub("#create-app");
    await expect(page.getByRole("heading", { name: "Acme CI is ready" })).toBeVisible();
    await look("app-ready");
    await press("Install it on GitHub");
    await expect(page.locator("#install-app")).toBeVisible();
    await onGithub("#request-install");
    await expect(page.getByRole("heading", { name: "Waiting for an owner on GitHub" })).toBeVisible();
    await look("not-an-owner");
  });

  await step("an installation that GitHub sent nobody back from", async () => {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Install the GitHub App and add a repository" })).toBeVisible();
    await look("overview-app-made");
    await press("Install the App");
    await expect(page.getByText("Acme CI is not installed on GitHub yet")).toBeVisible();
    await look("not-installed");
    await press("Install on GitHub");
    // An owner installs it, and the tab is closed before it comes back.
    await page.route("**/setup/github/installed**", (route) => route.abort());
    await onGithub("#install-app");
    await page.unroute("**/setup/github/installed**");
    await page.goto("/organizations/acme/add-repositories");
    await expect(page.getByText("Acme CI is installed on acme-gh")).toBeVisible();
    await look("installed-elsewhere");
    await press("Connect acme-gh");
  });

  await step("a repository", async () => {
    await expect(page.getByRole("checkbox", { name: /ledger/ })).toBeChecked();
    await look("choose");
    await press(/^Add 1 repository/);
    await expect(page.getByRole("heading", { level: 1, name: "ledger" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "GitHub Actions has 1 workflow here" })).toBeVisible();
    await look("repository");
    settings = page.url();
    await press("let their jobs run on your workers");
    await expect(page.getByRole("heading", { level: 1, name: "Runners for GitHub Actions" })).toBeVisible();
    await look("runner");
  });

  await step("the pipeline is committed before there is a worker", async () => {
    await outside({ do: "commit", repository: "acme-gh/ledger", text: "schema: 1\non: [push]\njobs:\n  test:\n    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662\n    steps:\n      - {id: test, run: 'true'}\n" });
    expect(await outside({ do: "push", id: 91, name: "acme-gh/ledger" })).toMatchObject({ Ok: 202 });
    await page.goto("/");
    await page.waitForTimeout(3000);
    await look("overview-run-no-worker");
    await page.goto("/runs");
    await look("runs");
    await page.goto("/queue");
    await look("queue");
    await page.goto(settings);
    await look("settings-after-push");
  });

  await step("a worker", async () => {
    await page.goto("/workers");
    await look("workers-empty");
    await page.goto("/workers/add");
    clicks++;
    await page.getByRole("radio", { name: /^Yes Builds can download/ }).check();
    await press("Create command");
    await expect(page.getByText("Waiting for the machine")).toBeVisible();
    await look("worker-command");
  });
  console.log(`${clicks} clicks here, ${there} on GitHub`);
  expect(errors).toEqual([]);
} catch (error) {
  failed = true;
  console.error(error instanceof Error ? error.stack!.slice(0, 2500) : error);
  console.error(`The page was ${page.url()} and said:\n${(await page.locator("body").innerText().catch(() => "")).slice(0, 3000)}`, errors);
}
await browser.close();
web.stop();
process.exit(failed ? 1 : 0);
