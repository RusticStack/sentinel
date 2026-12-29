import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const src = path.join(import.meta.dirname, "../../src");

// React shows what replaces a painted fallback no sooner than 300 ms after it, however fast it was read.
test("what the server reads comes through Soon and not through Suspense", () => {
  const files = globSync("**/*.tsx", { cwd: src }).map((file) => file.replaceAll("\\", "/"));
  assert.ok(files.length > 100);
  const found = files.filter((file) => {
    const text = readFileSync(path.join(src, file), "utf8");
    return /<Suspense\b/.test(text) && !text.startsWith('"use client"');
  });
  assert.deepEqual(found, []);
});
