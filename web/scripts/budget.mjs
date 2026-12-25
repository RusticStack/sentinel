/**
 * Holds the run page to its client script budget: `pnpm budget` after `pnpm build`. It counts what a browser fetches
 * for the page as served, compressed like a proxy would (gzip -9), and leaves out the `nomodule` file for browsers
 * that cannot run the rest.
 */
import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { gzipSync } from "node:zlib";

const LIMIT = 178_823;
const web = path.join(import.meta.dirname, "..");
const origin = "http://127.0.0.1:4390";

const server = spawn(process.execPath, [path.join(web, "test/serve.ts")], {
  stdio: ["ignore", "ignore", "inherit"],
  env: { ...process.env, PORT: "4390", SENTINEL_API: "" },
});
try {
  while (!(await fetch(`${origin}/healthz`).then((r) => r.ok, () => false))) await new Promise((r) => setTimeout(r, 200));
  const cookie = "__Host-sentinel_session=fake";
  const run = "run_019b4c7e-0002-7000-8000-000000015838";
  const attempt = "att_019b4c7e-0022-7000-8000-000000174218";
  const pages = { "run page": `/runs/${run}`, "log page": `/runs/${run}/logs/${attempt}`, "run feed": "/", "sign-in": "/login", "sign-up": "/register", "confirm address": "/verify-email", invitation: "/invitations/accept", account: "/account", "GitHub App": "/setup/github", "from GitHub": "/setup/github/created", setup: "/setup" };
  const signedOut = ["sign-in", "sign-up", "confirm address", "invitation", "setup"];
  let over = false;
  for (const [name, address] of Object.entries(pages)) {
    // Setup is the last page here: while it is open, sign-in leads to it.
    if (name === "setup") await fetch(`${origin}/__fake/account`, { method: "POST", body: JSON.stringify({ setup: { open: true, mail_configured: true } }) });
    const response = await fetch(origin + address, { headers: signedOut.includes(name) ? {} : { cookie } });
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
    console.log(`${name}: ${bytes} bytes in ${files.size} files`);
    over ||= bytes > LIMIT;
  }
  if (over) {
    console.error(`over the limit of ${LIMIT} bytes`);
    process.exitCode = 1;
  }
} finally {
  server.kill();
}
