/**
 * Holds every page to the client script budget: `pnpm budget` after `pnpm build`. It counts what a browser fetches
 * for a page as served, compressed like a proxy would (gzip -9), and leaves out the `nomodule` file for browsers
 * that cannot run the rest. It also refuses a page whose contents come after it, though the fake answers at once: a
 * reader would see a skeleton for 300 ms (`src/server/soon.tsx`).
 */
import { readFile } from "node:fs/promises";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { serving } from "../test/serving.ts";

/** Script in bytes on the wire. Each limit is the largest page it is for, and one percent. */
const LIMIT = 178_600;
const SIGNED_OUT = 162_900;
/** The pages that stay open all day, in a world of ordinary size. They are held to a size of document too. */
/** @type {Record<string, number>} */
const LIMITS = { overview: 179_600, queue: 175 * 1024, workers: 175 * 1024, worker: 181_900, runs: 173_800, repository: 175_600, "run page": 200 * 1024, "run summary": 200 * 1024 };
const SETUP = 171_200;
/** Pages of which one part may come late: it lies below everything else, in a place as high as it will be. */
const LATE = ["worker"];
const DOCUMENT = { bytes: 60 * 1024, elements: 1_500 };
const web = path.join(import.meta.dirname, "..");
const { origin, stop } = await serving(undefined, { SENTINEL_API: "" });
/** @param {RequestInit} [init] */
const ask = (/** @type {string} */ address, init) => fetch(origin + address, { signal: AbortSignal.timeout(30_000), ...init });
try {
  const cookie = "__Host-sentinel_session=fake; sentinel-scope=*";
  const run = "run_019b4c7e-0002-7000-8000-000000015838";
  const attempt = "att_019b4c7e-0022-7000-8000-000000174218";
  // Everything that a platform administrator who also administers the organization is sent.
  await ask(`/__fake/office`, { method: "POST", body: JSON.stringify({ admin: true, platform: true }) });
  const org = "/organizations/acme";
  const office = {
    queue: "/queue",
    workers: "/workers",
    worker: "/workers/wrk_019b4c7e-0001-4000-8000-000000006151",
    "add worker": "/workers/add",
    history: "/history",
    speed: "/history?repo=acme/app",
    "speed of a job": "/history?repo=acme/app&job=test",
    failures: "/history/failures?repo=acme/app",
    waiting: "/history/waits?repo=acme/app",
    comparison: `/history/compare?repo=acme/app&base=att_019b4c7e-0031-7000-8000-000000245489&head=${attempt}`,
    "log search": "/history/search?repo=acme/app&q=panicked",
    "flaky tests": "/history/flaky?repo=acme/app",
    repositories: "/repositories",
    "repository insights": "/repositories/repo_app/insights",
    "repository settings": "/repositories/repo_app/settings",
    organizations: "/organizations",
    ...Object.fromEntries(["", "/members", "/invitations", "/repositories", "/add-repositories", "/add-repositories/git", "/secrets?repo=app", "/service-accounts", "/service-accounts/usr_019b4c7e-0007-4000-8000-000000043057", "/storage", "/runner", "/runner?repo=app", "/activity", "/github"].map((section) => [`organization${section.replace(/usr_.*/, "one")}`, org + section])),
    ...Object.fromEntries(["", "/applications", "/registration", "/pools", "/servers", "/windows", "/updates", "/storage", "/storage?organization=acme", "/audit", "/log"].map((section) => [`platform${section}`, `/platform${section}`])),
  };
  const pages = { "run page": `/runs/${run}`, "run summary": `/runs/${run}/summary`, overview: "/", runs: "/runs", repository: "/repositories/repo_app", "sign-in": "/login", "sign-up": "/register", "confirm address": "/verify-email", invitation: "/invitations/accept", account: "/account", "GitHub App": "/setup/github", "from GitHub": "/setup/github/created", ...office, setup: "/setup" };
  const signedOut = ["sign-in", "sign-up", "confirm address", "invitation", "setup"];
  const over = [];
  const late = [];
  for (const [name, address] of Object.entries(pages)) {
    // Setup is the last page here: while it is open, sign-in leads to it.
    if (name === "setup") await ask(`/__fake/account`, { method: "POST", body: JSON.stringify({ setup: { open: true, mail_configured: true } }) });
    const headers = signedOut.includes(name) ? {} : { cookie };
    // The server loads the script of a lazy part with the first request for it, and has it from then on.
    await (await ask(address, { headers })).text();
    const response = await ask(address, { headers });
    if (!response.ok) throw new Error(`${name}: status ${response.status}`);
    const html = await response.text();
    const files = new Set();
    for (const [tag] of html.matchAll(/<script[^>]*>/g)) {
      const src = tag.match(/src="\/_next\/([^"?]+)/)?.[1];
      if (src && !/nomodule/i.test(tag)) files.add(src);
    }
    let bytes = 0;
    for (const file of files) {
      const size = gzipSync(await readFile(path.join(web, ".next", file)), { level: 9 }).length;
      if (process.argv.includes("--files")) console.log(`  ${size} ${file}`);
      bytes += size;
    }
    // What React puts where a fallback stands and something else is to come.
    const awaited = html.match(/<template id="B:/g)?.length ?? 0;
    if (awaited > Number(LATE.includes(name))) late.push(`${name} (${awaited})`);
    const sent = gzipSync(html, { level: 9 }).length;
    // What stands in scripts is text until it is drawn.
    const elements = html.replace(/<script[^>]*>[^]*?<\/script>/g, "").match(/<[a-z]/g)?.length ?? 0;
    console.log(`${name}: ${bytes} bytes in ${files.size} files, document ${sent} bytes, ${elements} elements`);
    if (bytes > (LIMITS[name] ?? (name === "setup" ? SETUP : signedOut.includes(name) ? SIGNED_OUT : LIMIT)) || (name in LIMITS && (sent > DOCUMENT.bytes || elements > DOCUMENT.elements))) over.push(name);
  }
  if (late.length) {
    console.error(`contents that come after the page: ${late.join(", ")}`);
    process.exitCode = 1;
  }
  if (over.length) {
    console.error(`over a limit: ${over.join(", ")}`);
    process.exitCode = 1;
  }
} finally {
  stop();
}
