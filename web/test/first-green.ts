/**
 * The owner's way on a deployment as it is in use, from the empty controller to the first green check on GitHub and to
 * the people who come in after that: the real binary behind HTTPS under a public name, a worker with Podman, and GitHub
 * under its own names. `crates/sentinel/tests/first_green.rs` runs it and plays GitHub's pages and API; the repository
 * itself and the checks are served here. TEXTS=1 prints what each page says.
 */
import { execFileSync, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as plain, request as send, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as secure } from "node:https";
import { connect, type Socket } from "node:net";
import path from "node:path";
import { createInterface } from "node:readline";
import { createServer as tls } from "node:tls";
import { type BrowserContext, chromium, expect, type Page } from "@playwright/test";
import { freePort } from "./serving.ts";
import { BUSYBOX, whole } from "./whole.ts";

const config: { binary: string; github: string; webhook_secret: string } = JSON.parse(process.argv[2]!);
const HOST = "ci.example.test";
const PASSWORD = "correct horse battery staple";
const REMOTE = "acme-gh/ledger";
const [proxyPort, githubPort, herePort] = [await freePort(), await freePort(), await freePort()];

/** Everything goes out through a proxy, which leads the names below to this machine and the rest to the internet. */
const { dir, at, webPort, admin, gitIn, repository, begin, worker, logs, stop } = await whole(config.binary, {
  publicUrl: `https://${HOST}`,
  env: (dir) => {
    const proxy = `http://127.0.0.1:${proxyPort}`;
    // An authority and its certificate: the controller refuses one that is both.
    const openssl = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test authority", "-keyout", "ca.key", "-out", "ca.crt");
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=test", "-keyout", "tls.key", "-out", "tls.csr");
    writeFileSync(path.join(dir, "tls.ext"), `basicConstraints=CA:FALSE\nsubjectAltName=DNS:github.com,DNS:api.github.com,DNS:${HOST}\n`);
    openssl("x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-days", "1", "-extfile", "tls.ext", "-out", "tls.crt");
    const system = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"].find(existsSync)!;
    writeFileSync(path.join(dir, "authorities.pem"), readFileSync(system, "utf8") + readFileSync(path.join(dir, "ca.crt"), "utf8"));
    // Sentinel gives Git an environment of its own, so the proxy stands before Git.
    mkdirSync(path.join(dir, "bin"));
    const git = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
    writeFileSync(path.join(dir, "bin/git"), `#!/bin/sh\nexec ${git} -c http.proxy=${proxy} -c http.sslCAInfo=${path.join(dir, "authorities.pem")} "$@"\n`);
    chmodSync(path.join(dir, "bin/git"), 0o755);
    return { PATH: `${path.join(dir, "bin")}:${process.env.PATH}`, HTTPS_PROXY: proxy, NO_PROXY: "127.0.0.1", SSL_CERT_FILE: path.join(dir, "authorities.pem") };
  },
});
const pair = { key: readFileSync(at("tls.key")), cert: readFileSync(at("tls.crt")) };
const join = (one: Socket, other: Socket) => {
  for (const [from, to] of [[one, other], [other, one]] as const) {
    from.pipe(to);
    from.on("error", () => to.destroy()).on("close", () => to.destroy());
  }
};
plain()
  .on("connect", (request: IncomingMessage, socket: Socket) => {
    const [name, port] = request.url!.split(":");
    const here = name === "github.com" || name === "api.github.com" ? githubPort : name === HOST ? herePort : null;
    const upstream = here ? connect(here, "127.0.0.1") : connect(Number(port), name);
    upstream.once("connect", () => socket.write("HTTP/1.1 200 Connected\r\n\r\n"));
    join(socket, upstream);
  })
  .listen(proxyPort, "127.0.0.1")
  .unref();
tls(pair, (socket) => join(socket, connect(webPort, "127.0.0.1"))).listen(herePort, "127.0.0.1").unref();

/** docs.github.com/rest/checks/runs: what was published, by its number. */
const checks: { id: number; name: string; status: string; conclusion: string | null; details_url: string; output?: { title: string; summary: string } }[] = [];
const refused: string[] = [];
secure(pair, (request: IncomingMessage, response: ServerResponse) => {
  const url = new URL(request.url!, "https://github.com");
  const pack = url.pathname.match(/^\/(.+?\/.+?)(?:\.git)?\/(info\/refs|git-upload-pack)$/);
  if (pack) {
    // Private: like GitHub, it asks for a user before it says anything.
    if (!request.headers.authorization) return response.writeHead(401, { "www-authenticate": 'Basic realm="GitHub"' }).end();
    const backend = spawn("git", ["http-backend"], {
      env: { ...process.env, GIT_PROJECT_ROOT: dir, GIT_HTTP_EXPORT_ALL: "1", PATH_INFO: `/origin.git/${pack[2]}`, REQUEST_METHOD: request.method, QUERY_STRING: url.search.slice(1), CONTENT_TYPE: request.headers["content-type"] ?? "", HTTP_CONTENT_ENCODING: String(request.headers["content-encoding"] ?? ""), GIT_PROTOCOL: String(request.headers["git-protocol"] ?? "") },
    });
    request.pipe(backend.stdin);
    const parts: Buffer[] = [];
    backend.stdout.on("data", (part) => parts.push(part));
    backend.on("close", () => {
      const all = Buffer.concat(parts);
      const end = all.indexOf("\r\n\r\n");
      const headers = Object.fromEntries(all.subarray(0, end).toString().split("\r\n").map((line) => line.split(/: (.*)/).slice(0, 2)));
      response.writeHead(Number.parseInt(headers.Status ?? "200"), headers).end(all.subarray(end + 4));
    });
    return;
  }
  const check = url.pathname.match(/\/check-runs(?:\/(\d+))?$/);
  if (check) {
    let body = "";
    request.on("data", (part) => (body += part)).on("end", () => {
      const reply = (status: number, value: unknown) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
      if (request.method === "GET") return reply(200, { total_count: checks.length, check_runs: checks });
      const known = checks.find(({ id }) => id === Number(check[1]));
      if (request.method === "PATCH" && known) return reply(200, Object.assign(known, JSON.parse(body)));
      checks.push({ id: checks.length + 7001, conclusion: null, ...JSON.parse(body) });
      reply(201, checks.at(-1));
    });
    return;
  }
  const upstream = send({ host: "127.0.0.1", port: new URL(config.github).port, method: request.method, path: request.url, headers: request.headers }, (answer) => {
    if (answer.statusCode! >= 400) refused.push(`${answer.statusCode} ${request.method} ${url.pathname}`);
    response.writeHead(answer.statusCode!, answer.headers);
    answer.pipe(response);
  });
  upstream.on("error", () => response.destroy());
  request.pipe(upstream);
})
  .listen(githubPort, "127.0.0.1")
  .unref();

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
/** Lets something happen on GitHub. */
async function outside(what: object): Promise<unknown> {
  console.log(`> ${JSON.stringify(what)}`);
  return JSON.parse(String((await lines.next()).value));
}

const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP ${HOST} 127.0.0.1:${herePort},MAP github.com 127.0.0.1:${githubPort}`] });
const errors: string[] = [];
expect.configure({ timeout: 20_000 });
let page: Page;
const machine = async (): Promise<BrowserContext> => {
  const context = await browser.newContext({ baseURL: `https://${HOST}`, ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  context.on("weberror", (error) => errors.push(error.error().message));
  page = await context.newPage();
  page.setDefaultTimeout(20_000);
  return context;
};
const press = (name: string | RegExp) => page.locator("main").getByRole("button", { name }).or(page.locator("main").getByRole("link", { name })).first().click();
async function look(name: string) {
  await page.waitForTimeout(500);
  if (process.env.TEXTS) console.log(`--- ${name} ${page.url()}\n${(await page.locator("#main").or(page.locator("body")).last().innerText()).replace(/\n+/g, " / ").slice(0, 1800)}`);
}
const step = async (name: string, work: () => Promise<unknown>) => {
  await work();
  console.log(`ok: ${name}`);
};
const title = (text: string | RegExp) => expect(page.getByRole("heading", { level: 1 })).toHaveText(text);

let failed = false;
try {
  repository("origin", "work");
  const push = async (subject: string, files: Record<string, string>) => {
    for (const [name, text] of Object.entries(files)) writeFileSync(at("work", name), text);
    gitIn("work", "add", "-A");
    gitIn("work", "commit", "-q", "-m", subject);
    gitIn("work", "push", "-q", at("origin.git"), "main");
    return gitIn("work", "rev-parse", "HEAD");
  };
  const first = await push("Begin", { "README.md": "A ledger.\n" });
  await begin();
  await outside({ do: "repository", id: 91, name: REMOTE, commit: first });
  const owner = await machine();

  await step("the setup, to the end", async () => {
    await page.goto("/");
    await page.getByLabel("Setup token").fill(readFileSync(at("controller/setup-token"), "utf8").trim());
    await press("Next");
    await page.getByLabel("Email address").fill("olive@example.invalid");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await press("Next");
    await press("Next");
    await page.getByLabel("First organization").fill("acme");
    await page.getByLabel("Your personal namespace").fill("olive");
    await look("deployment");
    await press("Next");
    await press("Next");
    await press("Create all of this");
    await title("Protect your account");
    await press("Not now");
    await title("Sentinel is ready");
    await press("Go to the overview");
    await look("overview");
  });

  await step("a GitHub App of the organization, made and installed", async () => {
    await page.goto("/organizations/acme/github");
    await look("github");
    await page.getByLabel("Organization on GitHub").fill("acme-gh");
    await press("Create on GitHub");
    await page.locator("#create-app").click();
    await title(/is ready$/);
    await look("app-ready");
    await press("Install it on GitHub");
    await page.locator("#install-app").click();
    await look("installed");
  });

  await step("the repository", async () => {
    await page.goto("/organizations/acme/add-repositories");
    await look("add");
    const box = page.getByRole("checkbox", { name: /ledger/ });
    if (!(await box.isChecked())) await box.check();
    await press(/^Add 1 repository/);
    await title("ledger");
    await look("repository");
  });

  await step("the worker", async () => {
    admin("pool", "create", "--name", "builders", "--tenant", "acme");
    await page.goto("/workers/add");
    await look("add a worker");
    await page.getByRole("radio", { name: "Yes Builds can download" }).check();
    await press("Create command");
    await title("Run this command on the machine");
    await look("the command");
    const [, secret] = (await page.getByRole("region", { name: "Command that adds the worker" }).innerText()).match(/<<'EOF'\n(.+)\nEOF/)!;
    await worker("oak", secret!);
    await title("oak is ready for jobs");
  });

  let commit = "";
  await step("a push, its run and the green check on the commit", async () => {
    commit = await push("Add the pipeline", { ".sentinel.yml": `schema: 1\non: [push]\njobs:\n  test:\n    image: ${BUSYBOX}\n    steps:\n      - {id: test, run: cat README.md}\n` });
    await outside({ do: "push", name: REMOTE, commit });
    await page.goto("/organizations/acme/github");
    const hook = (await page.locator("main").innerText()).match(/https:\/\/\S+\/api\/v1\/hooks\/github\/gha_[\w-]+/)![0];
    const installation = await outside({ do: "installation" });
    // docs.github.com/webhooks/webhook-events-and-payloads#push, as far as it is read.
    const body = JSON.stringify({ ref: "refs/heads/main", before: first, after: commit, created: false, deleted: false, forced: false, installation: { id: installation }, repository: { id: 91, full_name: REMOTE, default_branch: "main", private: true, owner: { id: 9000, login: "acme-gh" } }, sender: { id: 501, login: "olive-gh" }, pusher: { name: "olive-gh" }, head_commit: { id: commit, message: "Add the pipeline", author: { name: "Olive", username: "olive-gh" } } });
    const answer = await fetch(`http://127.0.0.1:${webPort}${new URL(hook).pathname}`, { method: "POST", headers: { "content-type": "application/json", "x-github-event": "push", "x-github-delivery": "72d3162e-cc78-11e3-81ab-4c9367dc0958", "x-hub-signature-256": `sha256=${createHmac("sha256", config.webhook_secret).update(body).digest("hex")}` }, body });
    console.log(`the delivery: ${answer.status} ${await answer.text()}`);
    await page.goto("/runs");
    await expect(page.locator("main [data-run]").getByRole("img", { name: "Passed" })).toBeVisible({ timeout: 90_000 });
    await look("runs");
    await expect.poll(() => checks.map(({ name, status, conclusion }) => `${name}: ${status}, ${conclusion}`).join("; "), { timeout: 30_000 }).toMatch(/completed, success/);
    console.log("checks:", JSON.stringify(checks));
    expect(checks.every(({ conclusion }) => conclusion === "success")).toBe(true);
  });
  await step("the check leads somebody signed out to the run, by the sign-in", async () => {
    const link = checks[0]!.details_url;
    expect(link.startsWith(`https://${HOST}/`), link).toBe(true);
    const other = await machine();
    await page.goto(link);
    await look("from the check");
    await page.getByLabel("User name").fill("olive@example.invalid");
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL(link.split("#")[0]!);
    await look("the run");
    await other.close();
  });

  await step("the owner links GitHub and comes in through it", async () => {
    await outside({ do: "as", id: 501, login: "olive-gh" });
    page = await owner.newPage();
    await page.goto("/account");
    await look("account");
    await page.getByRole("button", { name: /Link a GitHub account/ }).first().click();
    await page.waitForTimeout(2500);
    await look("linked");
  });

  let address = "";
  await step("the sign-in address, and an account that is linked", async () => {
    await page.goto("/organizations/acme/github");
    address = (await page.locator("main").innerText()).match(/https:\/\/\S+\/login\?organization=[0-9a-f]{32}/)![0];
    const other = await machine();
    await page.goto(address);
    await look("the door");
    await page.getByRole("link", { name: "Sign in with GitHub" }).click();
    await expect(page).toHaveURL(`https://${HOST}/`);
    await look("inside");
    await other.close();
  });

  await step("a friend who is invited by address, without mail delivery", async () => {
    page = await owner.newPage();
    await page.goto("/organizations/acme/invitations");
    await press("Add people");
    const adding = page.getByRole("dialog", { name: "Add people to acme" });
    await adding.getByLabel("Email address or user ID").fill("finn@example.com");
    await adding.getByRole("radio", { name: /^Operator/ }).check();
    await adding.getByRole("checkbox", { name: "ledger", exact: true }).check();
    await adding.getByRole("button", { name: "Add", exact: true }).click();
    await page.waitForTimeout(1500);
    const said = await page.locator("body").innerText();
    if (process.env.TEXTS) console.log(`--- invited / ${said.replace(/\n+/g, " / ").slice(0, 2500)}`);
    const link = said.match(/https:\/\/\S+\/invitations\/accept\S*#token=\S+/)?.[0] ?? (await page.locator("input[value*='/invitations/accept']").first().inputValue());
    await outside({ do: "as", id: 601, login: "finn-gh" });
    const friend = await machine();
    await page.goto(link);
    await look("invitation");
    await page.getByLabel("Email address").fill("finn@example.com");
    await page.getByLabel("Your name").fill("Finn");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Create account" }).click();
    await title("Confirm your address to join");
    await look("confirm");
    const confirm = admin("account", "email-link", "--user", "finn@example.com");
    const confirmation = confirm.match(/https:\/\/\S+/)?.[0];
    if (!confirmation) throw new Error("no link: " + confirm.slice(0, 40));
    await page.goto(confirmation);
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Confirm my address" }).click();
    await title("You are in");
    await look("in");
    await page.goto("/runs");
    if (page.url().includes("/login")) {
      await page.getByLabel("User name").fill("finn@example.com");
      await page.getByLabel("Password").fill(PASSWORD);
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
    }
    await expect(page.locator("main [data-run]").first()).toBeVisible();
    await look("the friend's runs");
    await friend.close();
  });

  await step("somebody who comes only with a GitHub account", async () => {
    admin("invite", "create", "--tenant", "acme", "--role", "operator", "--identity", "github:602");
    await outside({ do: "as", id: 602, login: "cora-gh" });
    const other = await machine();
    await page.goto(address);
    await page.getByRole("link", { name: "Sign in with GitHub" }).click();
    await expect(page).toHaveURL(`https://${HOST}/`);
    await look("inside, by GitHub alone");
    await other.close();
  });
  expect(errors).toEqual([]);
} catch (error) {
  failed = true;
  console.error(error instanceof Error ? error.stack!.slice(0, 2500) : error);
  console.error(`The page was ${page!?.url()} and said:\n${(await page!?.locator("body").innerText().catch(() => ""))?.slice(0, 3000)}`, errors);
  logs();
}
if (refused.length) console.log("GitHub refused:", [...new Set(refused)]);
if (failed) console.log("checks:", JSON.stringify(checks));
await browser.close();
await stop();
process.exit(failed ? 1 : 0);
