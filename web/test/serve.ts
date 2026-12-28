/**
 * The built interface behind the split proxy, against the fake controller or, with `SENTINEL_API`, a real one:
 *
 *     pnpm build && node test/serve.ts      # http://127.0.0.1:4310, user "dana", password "correct horse"
 *
 * `UGLY=1` serves the world of `test/fake/ugly.ts`, `UGLY='{"workers":1}'` a variation of it.
 */
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { fakeController } from "./fake/controller.ts";
import { front } from "./fake/front.ts";
import { uglyFrom } from "./fake/ugly.ts";

const port = Number(process.env.PORT ?? 4310);
const listen = (server: Server, at: number) =>
  new Promise<number>((resolve) => server.listen(at, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));

let controller = process.env.SENTINEL_API ? Number(new URL(process.env.SENTINEL_API).port) : 0;
if (!controller) controller = await listen(fakeController({ ugly: uglyFrom(process.env.UGLY) }).server, 0);

const probe = createServer();
const webPort = await listen(probe, 0);
await new Promise((resolve) => probe.close(resolve));
const web = spawn(process.execPath, [path.join(import.meta.dirname, "../.next/standalone/server.mjs")], {
  stdio: ["ignore", "inherit", "inherit"],
  env: {
    ...process.env,
    NODE_ENV: "production",
    PORT: String(webPort),
    HOST: "127.0.0.1",
    SENTINEL_API: `http://127.0.0.1:${controller}`,
    SENTINEL_CLIENT_IP_HEADER: "x-forwarded-for",
  },
});
web.on("exit", (code) => process.exit(code ?? 1));
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    web.kill();
    process.exit(0);
  });
}
const deadline = Date.now() + 30_000;
for (;;) {
  if (Date.now() > deadline) {
    console.error("the web server did not answer within 30 s");
    web.kill();
    process.exit(1);
  }
  const up = await fetch(`http://127.0.0.1:${webPort}/healthz`).then((response) => response.ok, () => false);
  if (up) break;
  await new Promise((resolve) => setTimeout(resolve, 100));
}
// Killed from outside without a signal it could handle, this process would leave the server behind; a caller that may
// do so holds its standard input open instead and closes it when it is done.
if (process.env.SERVE_UNTIL_EOF) {
  process.stdin.resume().on("end", () => {
    web.kill();
    process.exit(0);
  });
}
await listen(front({ controller, web: webPort }), port);
console.log(`http://127.0.0.1:${port} (controller ${controller}, web ${webPort}, web pid ${web.pid})`);
