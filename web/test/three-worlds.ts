/**
 * One controller for three worlds that share two workers: somebody's own space, one organization with a friend in it and
 * one with coworkers. Each organization has a GitHub App of its own, and the owner belongs to all three. Everybody signs
 * in, waits for the others' jobs and walks through every page, and nobody may meet a name of a world that is not theirs.
 *
 *     node test/three-worlds.ts <path of the sentinel binary>      # TEXTS=directory keeps what every page said
 *
 * It needs what deployment.ts needs. GitHub is played here, by what docs.github.com says of a user access token, `GET /user` and `GET /app`.
 */
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { type BrowserContext, chromium, expect, type Page, type Response } from "@playwright/test";
import { freePort } from "./serving.ts";
import { BUSYBOX, whole } from "./whole.ts";

const { at, origin, aside, admin, gitIn, repository, server, begin, worker, logs, stop } = await whole(process.argv[2]);
const PASSWORD = "correct horse battery staple";
const OWNER = "olive@example.invalid";
const githubPort = await freePort();

/** The worlds, and every word that belongs to one of them alone. */
const WORLDS = {
  river: { repo: "diary", words: ["river", "diary"] },
  acme: { repo: "ledger", words: ["acme", "ledger", "finn"] },
  northwind: { repo: "atlas", words: ["northwind", "atlas", "cora", "carl"] },
} as const;
type World = keyof typeof WORLDS;
const APPS = { acme: { id: 11, name: "Acme builds" }, northwind: { id: 22, name: "Northwind builds" } };

/** Who sits before the browser when GitHub is asked who it is. */
let visitor = { id: 0, login: "" };
const github = createServer((request, response) => {
  const url = new URL(request.url!, "http://github.invalid");
  const reply = (status: number, body: unknown) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
  if (url.pathname === "/login/oauth/authorize") return response.writeHead(302, { location: url.searchParams.get("redirect_uri") + "?code=" + visitor.id + "&state=" + url.searchParams.get("state") }).end();
  let body = "";
  request.on("data", (chunk) => (body += chunk));
  request.on("end", () => {
    if (url.pathname === "/login/oauth/access_token") return reply(200, { access_token: "gho_" + new URLSearchParams(body).get("code"), token_type: "bearer", scope: "" });
    const token = (request.headers.authorization ?? "").replace(/^\w+ /, "");
    if (url.pathname === "/user") return reply(200, { id: Number(token.slice(4)), login: visitor.login, name: visitor.login });
    if (url.pathname === "/app") {
      const { iss } = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString());
      const [slug, app] = Object.entries(APPS).find(([, { id }]) => String(id) === String(iss))!;
      return reply(200, { id: app.id, slug: slug + "-builds", name: app.name, html_url: "https://github.com/apps/" + slug + "-builds", owner: { login: slug, id: app.id * 100 } });
    }
    reply(url.pathname.startsWith("/app/") ? 200 : 404, []);
  });
}).listen(githubPort, "127.0.0.1");

const browser = await chromium.launch();
const problems: string[] = [];
const call = async (context: BrowserContext, method: string, address: string, data?: unknown): Promise<any> => {
  const me = await context.request.get("/api/v1/me");
  const { csrf } = me.ok() ? await me.json() : { csrf: "" };
  const answer = await context.request.fetch("/api/v1" + address, { method, headers: { "x-sentinel-csrf": csrf ?? "", origin }, data });
  if (!answer.ok()) throw new Error(method + " " + address + ": " + answer.status() + " " + (await answer.text()));
  return answer.json().catch(() => null);
};
const texts: string[] = [];
const hiddenFor = (...own: World[]) => {
  const words = Object.entries(WORLDS).flatMap(([name, { words }]) => (own.includes(name as World) ? [] : words));
  return new RegExp(".{0,60}\\b(" + words.join("|") + ")\\b.{0,60}", "i");
};
/** What a page says in the end. `hidden`: what must be neither on it nor in anything it was sent, but for its own address. */
async function look(page: Page, who: string, address: string, hidden: RegExp | null) {
  const answers: Promise<string>[] = [];
  const heard = (response: Response) => {
    if (!/_next\/static|\/events/.test(response.url())) answers.push(response.text().then((text) => response.url() + "\n" + text, () => ""));
  };
  page.on("response", heard);
  await page.goto(address);
  await page.waitForTimeout(700);
  page.off("response", heard);
  const text = (await page.title()) + "\n" + (await page.locator("body").innerText());
  texts.push("######## " + who + " " + address + " -> " + page.url().replace(origin, "") + "\n" + text);
  if (hidden) {
    for (const said of [text, ...(await Promise.all(answers))]) {
      const found = said.match(hidden);
      if (found) problems.push(who + " meets on " + address + ": " + found[0]);
    }
  }
  return text;
}
const step = async (name: string, work: () => Promise<unknown>) => {
  await work();
  console.log("ok: " + name);
};
const JOB = `    image: ${BUSYBOX}
    resources: {cpu: "1", memory: 256MiB, disk: 1GiB}
`;
const PIPELINE = `schema: 1
on: [manual]
inputs:
  ask: {type: choice, values: ["yes", "no"], default: "no", description: Ask first}
jobs:
  ship:
    if: \${{ inputs.ask == 'yes' }}
    approval: {ask: Ship it?}
${JOB}    steps:
      - {id: ship, run: echo shipped}
  build:
    if: \${{ inputs.ask == 'no' }}
${JOB}    steps:
      - {id: build, run: echo building && sleep 5}
`;

let failed = false;
let last: Page | undefined;
const machine = async () => {
  const context = await browser.newContext({ baseURL: origin, viewport: { width: 1440, height: 900 } });
  last = await context.newPage();
  return { context, page: last };
};
try {
  await begin();
  const nobody = await machine();
  await step("before the setup", async () => {
    await look(nobody.page, "nobody", "/", null);
  });
  const owner = await machine();
  const codes: Record<string, string> = {};
  await step("one deployment with three worlds, two shared machines and an App for each organization", async () => {
    await call(owner.context, "POST", "/setup", { token: readFileSync(at("controller/setup-token"), "utf8").trim(), email: OWNER, password: PASSWORD, registration: "invite-only", instance_name: "Sentinel", display_name: "Olive", personal_namespace: "river", organization: "acme" });
    await owner.context.clearCookies();
    await owner.page.goto("/login");
    await owner.page.getByLabel("User name").fill(OWNER);
    await owner.page.getByLabel("Password").fill(PASSWORD);
    await owner.page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(owner.page).toHaveURL(origin + "/");
    const { user } = await call(owner.context, "GET", "/me");
    await call(owner.context, "POST", "/admin/tenants", { slug: "northwind" });
    await call(owner.context, "PUT", "/tenants/northwind/members/" + user, { role: "admin", reason: "their first administrator" });
    for (const [slug, app] of Object.entries(APPS)) {
      const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs1", format: "pem" } });
      const base = "http://127.0.0.1:" + githubPort;
      await aside(["admin", "github", "add", "--tenant", slug, "--data-dir", at("controller")], JSON.stringify({ app_id: app.id, private_key: privateKey, client_id: "client-" + slug, client_secret: "secret-" + slug, webhook_secret: "0123456789abcdef-" + slug, web_url: base, api_url: base }));
    }
    for (const line of admin("github", "list").split("\n")) {
      const { organization, sign_in_path } = JSON.parse(line);
      codes[organization] = sign_in_path;
    }
    const pool = await call(owner.context, "POST", "/admin/pools", { name: "builders", kind: "shared" });
    for (const world of Object.keys(WORLDS)) await call(owner.context, "PUT", "/admin/pools/" + pool.id + "/grants/" + world, {});
    for (const name of ["oak", "elm"]) {
      const { secret } = await call(owner.context, "POST", "/admin/worker-enrollments", { pool: pool.id, name, exposed: true, cpu_millis: 2000, memory_bytes: 2 ** 30 });
      await worker(name, secret);
    }
    admin("settings", "set", "source_destinations", JSON.stringify([server().server]));
    for (const [world, { repo }] of Object.entries(WORLDS)) {
      repository(repo, repo);
      writeFileSync(at(repo, ".sentinel.yml"), PIPELINE);
      gitIn(repo, "add", "-A");
      gitIn(repo, "commit", "-q", "-m", "Begin");
      gitIn(repo, "push", "-q", at(repo + ".git"), "main");
      await call(owner.context, "POST", "/tenants/" + world + "/repos", { name: repo, source: { remote: server().remote(repo), trust: server().trust, credential: { kind: "ssh", private_key: server().key } } });
    }
    for (const [slug, id, role] of [["acme", 501, "admin"], ["northwind", 601, "admin"], ["northwind", 602, "operator"]] as const) admin("invite", "create", "--tenant", slug, "--role", role, "--identity", "github:" + id);
  });

  /** Signs in through the button of the page at address. */
  async function through(who: { id: number; login: string }, address: string) {
    const place = await machine();
    visitor = who;
    await place.page.goto(address);
    await place.page.getByRole("link", { name: "Sign in with GitHub" }).click();
    await place.page.waitForTimeout(1500);
    return place;
  }
  const people: Record<string, Awaited<ReturnType<typeof machine>>> = {};
  await step("each finds the way in through the App of the own organization", async () => {
    people.finn = await through({ id: 501, login: "finn" }, codes.acme!);
    people.cora = await through({ id: 601, login: "cora" }, codes.northwind!);
    people.carl = await through({ id: 602, login: "carl" }, codes.northwind!);
    for (const [name, { page }] of Object.entries(people)) console.log(name, "arrived at", page.url().replace(origin, ""), "|", (await page.locator("body").innerText()).replaceAll("\n", " / ").slice(0, 200));
    // The right person at the wrong door, and somebody of neither.
    for (const [name, id, code] of [["cora at the friend's door", 601, codes.acme], ["a stranger", 999, codes.northwind]] as const) {
      const { page, context } = await through({ id, login: "x" }, code!);
      texts.push("######## " + name + " -> " + page.url().replace(origin, "") + "\n" + (await page.title()) + "\n" + (await page.locator("body").innerText()));
      await context.close();
    }
    const { members } = await call(owner.context, "GET", "/tenants/northwind/members");
    const carl = members.find((member: any) => member.display_name === "carl" || member.role === "operator");
    await call(owner.context, "PUT", "/tenants/northwind/repos/atlas/grants/" + carl.user, { access: ["read", "run"] });
  });

  const launch = (context: BrowserContext, world: World, ask = "no") => call(context, "POST", "/tenants/" + world + "/repos/" + WORLDS[world].repo + "/runs", { inputs: { ask } });
  const runs: Record<string, string[]> = { river: [], acme: [], northwind: [] };
  await step("three worlds want the machines at once", async () => {
    // Both workers are on this machine, whose two cores they share, so two jobs run at a time.
    for (let i = 0; i < 6; i++) runs.acme!.push((await launch(people.finn!.context, "acme")).id);
    for (let i = 0; i < 3; i++) runs.river!.push((await launch(owner.context, "river")).id);
    for (let i = 0; i < 3; i++) runs.northwind!.push((await launch(people.carl!.context, "northwind")).id);
    await look(people.cora!.page, "cora (waiting)", "/queue", hiddenFor("northwind"));
    await look(people.carl!.page, "carl (waiting)", "/queue", hiddenFor("northwind"));
    await look(people.carl!.page, "carl (waiting)", "/runs/" + runs.northwind!.at(-1), hiddenFor("northwind"));
    await look(people.carl!.page, "carl (waiting)", "/workers", hiddenFor("northwind"));
    await look(people.cora!.page, "cora (waiting)", "/", hiddenFor("northwind"));
    await look(people.finn!.page, "finn (waiting)", "/queue", hiddenFor("acme"));
    // The pages of a member say the same as when only their own organization were here.
    expect(texts.filter((text) => /\((waiting)\)/.test(text)).join("\n")).not.toMatch(/\bIdle\b|other organi[sz]ations/);
    await owner.context.addCookies([{ name: "sentinel-scope", value: "*", url: origin }]);
    for (const address of ["/", "/queue", "/workers", "/runs"]) {
      const text = await look(owner.page, "olive (waiting, all)", address, null);
      if (address === "/queue") for (const { repo } of Object.values(WORLDS)) expect(text).toContain(repo);
    }
    const { jobs } = await call(people.carl!.context, "GET", "/queue?tenant=northwind");
    expect(new Set(jobs.map(({ reason }: { reason: { text: string } }) => reason.text))).toEqual(new Set(["waiting for a free worker"]));
    const all = Object.entries(runs).flatMap(([world, ids]) => ids.map((id) => [world, id] as const));
    const done: { world: string; asked: number; started: number; state: string }[] = [];
    for (const [world, id] of all) {
      await expect.poll(async () => (await call(owner.context, "GET", "/runs/" + id)).finished_ms, { timeout: 180_000 }).toBeTruthy();
      const found = await call(owner.context, "GET", "/runs/" + id);
      done.push({ world, asked: found.created_ms, started: found.jobs.find((job: any) => job.name === "build").timestamps.leased_ms, state: found.state });
    }
    const first = Math.min(...done.map(({ asked }) => asked));
    done.sort((a, b) => a.started - b.started);
    console.log("starts:", done.map(({ world, asked, started, state }) => ((started - first) / 1000).toFixed(1) + " " + world + " (waited " + ((started - asked) / 1000).toFixed(1) + (state === "passed" ? ")" : ", " + state + ")")).join("\n        "));
  });

  await step("what the owner does in each world", async () => {
    for (const world of Object.keys(WORLDS) as World[]) {
      const { id } = await launch(owner.context, world, "yes");
      await expect.poll(async () => (await call(owner.context, "GET", "/approvals?run=" + id)).approvals.length).toBe(1);
      const [{ job, asked_ms }] = (await call(owner.context, "GET", "/approvals?run=" + id)).approvals;
      await call(owner.context, "POST", "/jobs/" + job.id + "/approve", { asked_ms });
      await expect.poll(async () => (await call(owner.context, "GET", "/runs/" + id)).finished_ms, { timeout: 60_000 }).toBeTruthy();
      await call(owner.context, "POST", "/runs/" + id + "/rerun", { jobs: "all" });
      runs[world]!.push(id);
    }
    await call(owner.context, "POST", "/tenants/northwind/invitations", { email: "dora@example.invalid", role: "reader" });
    await call(owner.context, "POST", "/tenants/acme/invitations", { email: "finns-brother@example.invalid", role: "reader" });
  });

  const { pools } = await call(owner.context, "GET", "/workers?tenant=northwind");
  const machines: string[] = pools.flatMap((pool: any) => pool.workers.map((worker: any) => worker.id));
  const users = Object.fromEntries((await call(owner.context, "GET", "/tenants/northwind/members")).members.map((member: any) => [member.display_name, member.user]));
  const pages = (world: World) => ["/", "/runs", "/repositories", "/queue", "/workers", ...machines.map((id) => "/workers/" + id), "/history", "/history/waits", "/organizations", "/organizations/" + world, ...["members", "invitations", "repositories", "github", "secrets", "service-accounts", "storage", "runner", "activity", "add-repositories"].map((part) => "/organizations/" + world + "/" + part), "/runs/" + runs[world]!.at(-1), "/account", "/platform", "/platform/pools"];
  await step("everybody walks through the pages", async () => {
    for (const address of pages("northwind")) {
      await look(people.cora!.page, "cora", address, hiddenFor("northwind"));
      await look(people.carl!.page, "carl", address, hiddenFor("northwind"));
    }
    await look(people.cora!.page, "cora", "/organizations/northwind/members/" + users.Olive, hiddenFor("northwind"));
    for (const address of pages("acme")) await look(people.finn!.page, "finn", address, hiddenFor("acme"));
    for (const address of [...pages("northwind"), "/platform/audit", "/platform/servers"]) await look(owner.page, "olive", address, null);
  });
  await step("what is in another world looks like what is nowhere", async () => {
    const missing = "run_" + randomUUID();
    for (const [there, nowhere] of [["/runs/" + runs.acme![0], "/runs/" + missing], ["/organizations/acme", "/organizations/nowhere"], ["/organizations/acme/members", "/organizations/nowhere/members"], ["/runs?repository=acme/ledger", "/runs?repository=nowhere/nothing"]] as const) {
      const [one, other] = [await look(people.cora!.page, "cora", there, null), await look(people.cora!.page, "cora", nowhere, null)];
      expect(one.replaceAll("acme", "nowhere").replaceAll("ledger", "nothing")).toBe(other);
    }
  });
  await step("a link to a run leads somebody who is signed out to their own door", async () => {
    await people.cora!.context.clearCookies();
    const text = await look(people.cora!.page, "cora (signed out)", "/runs/" + runs.northwind![0], hiddenFor());
    expect(text).toContain("It has a sign-in address of its own");
  });
  await step("nobody's pages", async () => {
    for (const address of ["/", "/login", "/setup", "/register", "/forgot-password", "/verify-email", "/invitations/accept", "/no/such/page", "/runs/" + runs.acme![0], "/login?organization=" + "0".repeat(32), codes.acme!, codes.northwind!, "/login?reason=ended"]) await look(nobody.page, "nobody", address, hiddenFor());
    for (const address of ["/api/v1/health", "/api/v1/setup", "/api/v1/sign-in", "/api/v1/sign-in?organization=acme", "/api/v1/tenants", "/auth/github/start", "/auth/github/callback?code=1&state=2"]) {
      const answer = await nobody.context.request.get(address, { maxRedirects: 0 });
      texts.push("######## nobody " + address + " " + answer.status() + "\n" + (await answer.text()).slice(0, 700));
    }
  });
} catch (error) {
  failed = true;
  console.error(error instanceof Error ? error.stack!.slice(0, 2500) : error);
  console.error("The page was " + last?.url() + " and said:\n" + (await last?.locator("body").innerText().catch(() => ""))?.slice(0, 1500));
  logs();
}
if (process.env.TEXTS) writeFileSync(path.join(process.env.TEXTS, "texts.txt"), texts.join("\n\n"));
for (const problem of new Set(problems)) console.error("PROBLEM: " + problem);
await browser.close();
github.close();
await stop();
process.exit(failed || problems.length ? 1 : 0);
