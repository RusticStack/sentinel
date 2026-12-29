import assert from "node:assert/strict";
import { globSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const src = path.join(import.meta.dirname, "../../src");
/** The client half of `Soon`. */
const ALLOWED = ["components/page/kept.tsx"];
const WAITS = /import\s*(?:\w+\s*,\s*)?\{[^}]*\b(?:lazy|Suspense)\b[^}]*\}\s*from\s*["']react["']|\bReact\.(?:lazy|Suspense)\b/;

// React shows what replaces a painted fallback no sooner than 300 ms after it, however soon it was there.
test("what the server reads comes through Soon, what a press opens through later, and nothing through lazy or Suspense", () => {
  assert.match('import { lazy, useState } from "react";', WAITS);
  assert.match('import {\n  Suspense,\n} from "react";', WAITS);
  assert.doesNotMatch('import { useState } from "react";\nimport { later } from "@/lib/later";', WAITS);
  const files = globSync("**/*.{ts,tsx}", { cwd: src }).map((file) => file.replaceAll("\\", "/"));
  assert.ok(files.length > 100);
  const found = files.filter((file) => WAITS.test(readFileSync(path.join(src, file), "utf8")));
  assert.deepEqual(found, ALLOWED);
});
