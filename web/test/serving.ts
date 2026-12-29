import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";

const web = path.join(import.meta.dirname, "..");

/**
 * Runs `test/serve.ts` on `port` until `stop`, or until this process ends however it ends. Throws at once when there
 * is no build or the server exits, and after 30 s when it does not answer.
 */
export async function serving(port: number, env: Record<string, string> = {}): Promise<{ origin: string; stop: () => void }> {
  if (!existsSync(path.join(web, ".next/standalone/server.mjs"))) throw new Error("there is no build to serve: pnpm build");
  // It stops when its input closes, which also happens when this process is killed.
  const server = spawn(process.execPath, [path.join(web, "test/serve.ts")], { stdio: ["pipe", "ignore", "inherit"], env: { ...process.env, ...env, PORT: String(port), SERVE_UNTIL_EOF: "1" } });
  const origin = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 30_000;
  for (;;) {
    if (server.exitCode !== null || server.signalCode !== null) throw new Error(`the server ended with ${server.exitCode ?? server.signalCode}`);
    if (await fetch(`${origin}/healthz`, { signal: AbortSignal.timeout(2000) }).then((response) => response.ok, () => false)) break;
    if (Date.now() > deadline) {
      server.kill();
      throw new Error("the server did not answer within 30 s");
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return { origin, stop: () => server.stdin.end() };
}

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
