import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const src = path.join(import.meta.dirname, "../../src");

/** Every module that a file takes values from, with the way there. */
function reached(file: string, way: string[] = [], seen = new Map<string, string[]>()): Map<string, string[]> {
  for (const [, from] of readFileSync(file, "utf8").matchAll(/^import (?!type )(?:[^;]*? from )?"([^"]+)";/gm)) {
    if (seen.has(from!)) continue;
    const here = [...way, path.relative(src, file)];
    seen.set(from!, here);
    const base = from!.startsWith("@/") ? path.join(src, from!.slice(2)) : from!.startsWith(".") ? path.join(path.dirname(file), from!) : null;
    const next = base && ["", ".ts", ".tsx", "/index.ts", "/index.tsx"].map((end) => base + end).find((each) => /\.tsx?$/.test(each) && existsSync(each));
    if (next) reached(next, here, seen);
  }
  return seen;
}

// Next sends these with every page, in a part of their own, so what they take arrives twice.
for (const page of ["error.tsx", "not-found.tsx", "(app)/error.tsx"])
  test(`${page} costs no page the script of Next's links`, () => {
    const all = reached(path.join(src, "app", page));
    assert.ok(all.size > 2, "it reads the imports");
    assert.equal(all.get("next/link")?.join(" > "), undefined);
  });
