import assert from "node:assert/strict";
import { test } from "node:test";
import type { RunInput, Startable } from "../../src/api/types.ts";
import { initialOf, nothingToStart, refusedInput, valueOf } from "../../src/features/repository/start.ts";

const workers: RunInput = { name: "workers", type: "integer", description: null, default: 2, min: 1, max: 8 };
const target: RunInput = { name: "target", type: "choice", description: null, default: null, values: ["a", "b"] };
const tag: RunInput = { name: "tag", type: "string", description: null, default: null, min_length: 0, max_length: 9 };

test("a value goes to the controller with its type, or not at all", () => {
  assert.deepEqual([initialOf(workers), initialOf(target), initialOf(tag)], ["2", "", ""]);
  assert.deepEqual(valueOf(workers, "8"), { value: 8 });
  for (const text of ["", " ", "9", "0", "1.5", "two"]) assert.ok("problem" in valueOf(workers, text), text);
  assert.ok("problem" in valueOf(target, ""));
  assert.ok("problem" in valueOf(tag, ""));
  assert.deepEqual(valueOf({ ...tag, default: "" }, ""), { value: "" });
});

test("a refusal stands at the input it names, and any other at the form", () => {
  assert.deepEqual(refusedInput("inputs.tag: at most 9 bytes", [tag]), { "input-tag": "It must be at most 9 bytes." });
  assert.deepEqual(refusedInput("inputs.other: required", [tag]), { form: "inputs.other: required" });
  assert.deepEqual(refusedInput("pipeline: broken", [tag]), { form: "pipeline: broken" });
});

test("nothing to start always has a reason", () => {
  const of = (extra: Partial<Startable>) => nothingToStart({ path: ".sentinel.yml", branch: "main", state: "valid", error: null, pipelines: [], ...extra } as Startable);
  const pipeline = { name: null, manual: true, secrets: false, jobs: [], inputs: [] };
  assert.equal(of({ pipelines: [pipeline] }), null);
  assert.match(of({ pipelines: [{ ...pipeline, secrets: true }] })!, /secrets/);
  assert.match(of({ pipelines: [{ ...pipeline, manual: false }] })!, /Add `manual`/);
  assert.match(of({ state: "missing" })!, /main has no/);
  assert.match(of({ state: "invalid", error: { line: 3, message: "x: unknown key" } })!, /Line 3: x/);
});
