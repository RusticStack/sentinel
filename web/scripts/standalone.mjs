/**
 * Completes `next build`'s standalone server, which is `.next/standalone` and needs only Node.
 *
 * Next leaves the browser's files out so that a CDN can hold them; Sentinel serves them itself. And Next takes the
 * address to listen on from `HOSTNAME`, which container runtimes set to the container's name, and listens everywhere
 * without it: `server.mjs` reads `HOST` instead and stays on loopback unless told otherwise.
 */
import { cp, writeFile } from "node:fs/promises";
import path from "node:path";

const next = path.join(import.meta.dirname, "../.next");
await cp(path.join(next, "static"), path.join(next, "standalone/web/.next/static"), { recursive: true });
await writeFile(
  path.join(next, "standalone/server.mjs"),
  `process.env.HOSTNAME = process.env.HOST || "127.0.0.1";
await import("./web/server.js");
`,
);
