/** Whether what a real controller answers is what `src/api` says it answers. */
import { spawnSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { BrowserContext } from "@playwright/test";

const web = path.join(import.meta.dirname, "..");

/** `module`: a file of `src/api`. */
export type Answer = [module: string, type: string, value: unknown];

/**
 * Writes the real responses down as literals that must satisfy their types, and lets the compiler judge. A literal is
 * checked in both directions: a field the type lacks is as much an error as one the response lacks.
 */
export async function judge(answers: Answer[]) {
  const source = answers.map(([module, type, value]) => `(${JSON.stringify(value, null, 1)}) satisfies import("../../src/api/${module}.ts").${type};`).join("\n");
  const into = path.join(web, ".next/contract");
  await mkdir(into, { recursive: true });
  await writeFile(path.join(into, "responses.ts"), `export {};\n${source}\n`);
  await writeFile(path.join(into, "tsconfig.json"), JSON.stringify({ extends: "../../tsconfig.json", include: ["responses.ts"], exclude: [], compilerOptions: { incremental: false, plugins: [] } }));
  const checked = spawnSync(process.execPath, [path.join(web, "node_modules/typescript/bin/tsc"), "-p", into], { encoding: "utf8", timeout: 120_000 });
  if (checked.status !== 0) throw new Error(`a response does not match its type:\n${checked.stdout}${checked.stderr}`);
}

/** The first events of a stream, up to one called `last`. */
export async function events(context: BrowserContext, origin: string, at: string, last: string): Promise<[name: string, data: string][]> {
  const cookie = (await context.cookies()).map(({ name, value }) => `${name}=${value}`).join("; ");
  const response = await fetch(`${origin}/api/v1${at}`, { headers: { cookie }, signal: AbortSignal.timeout(20_000) });
  if (response.headers.get("content-type") !== "text/event-stream") throw new Error(`${at}: status ${response.status}`);
  let text = "";
  for await (const piece of response.body!.pipeThrough(new TextDecoderStream())) {
    text += piece;
    const found = [...text.matchAll(/event: (.+)\n(?:id: .+\n)?data: (.+)\n\n/g)].map(([, name, data]): [string, string] => [name!, data!]);
    const end = found.findIndex(([name]) => name === last);
    if (end >= 0) return found.slice(0, end + 1);
  }
  throw new Error(`${at}: no ${last} event came`);
}

export async function json(context: BrowserContext, at: string): Promise<unknown> {
  const response = await context.request.get(at);
  if (!response.ok()) throw new Error(`${at}: status ${response.status()}`);
  return response.json();
}
