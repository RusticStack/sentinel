import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import type { Readable } from "node:stream";
import { setTimeout } from "node:timers/promises";

const web = path.join(import.meta.dirname, "..");

type Served = { origin: string; stop: () => void };

/**
 * Runs `test/serve.ts` until `stop`, or until this process ends however it ends. Throws at once when there is no build
 * or the server exits, and after 30 s when it does not answer. Without a `port` it takes a free one, and another when
 * a server that started beside it was faster.
 */
export async function serving(port?: number, env: Record<string, string> = {}): Promise<Served> {
  if (!existsSync(path.join(web, ".next/standalone/server.mjs"))) throw new Error("there is no build to serve: pnpm build");
  for (let left = port === undefined ? 4 : 0; ; left--) {
    const served = await start(port ?? (await freePort()), env);
    if (typeof served === "object") return served;
    if (left === 0) throw new Error(`the server ended with ${served}`);
  }
}

/** Or what the server ended with. */
async function start(port: number, env: Record<string, string>): Promise<Served | number | string> {
  // It stops when its input closes, which also happens when this process is killed.
  const server = spawn(process.execPath, [path.join(web, "test/serve.ts")], { stdio: ["pipe", "pipe", "inherit"], env: { ...process.env, ...env, PORT: String(port), SERVE_UNTIL_EOF: "1" } });
  const origin = `http://127.0.0.1:${port}`;
  // Its own word: a request could be answered by another server that has the port.
  const ready = said(server.stdout, `${origin} (`).then(() => ({ origin, stop: () => void server.stdin.end() }));
  const ended = once(server, "exit").then(([code, signal]) => (code ?? signal) as number | string);
  const late = setTimeout(30_000, undefined, { ref: false });
  const served = await Promise.race([ready, ended, late]);
  if (served !== undefined) return served;
  server.kill();
  throw new Error("the server did not answer within 30 s");
}

/** Until a process has written `words`. What it writes afterwards is read too, or it would block. */
export const said = (output: Readable, words: string) =>
  new Promise<void>((resolve) => {
    let all = "";
    output.on("data", (chunk) => {
      if (all.includes(words)) return;
      all += chunk;
      if (all.includes(words)) resolve();
    });
  });

/**
 * A port for a server that starts in a moment. Below the range that the system gives to outgoing connections and to
 * whoever asks for any port, or another program could have it by then.
 */
export async function freePort(): Promise<number> {
  for (;;) {
    const port = 10_240 + Math.floor(Math.random() * 20_000);
    const probe = createServer();
    const free = await new Promise<boolean>((resolve) => probe.once("error", () => resolve(false)).listen(port, "127.0.0.1", () => resolve(true)));
    if (!free) continue;
    await new Promise((resolve) => probe.close(resolve));
    return port;
  }
}
