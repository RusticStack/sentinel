import assert from "node:assert/strict";
import test from "node:test";
import type { Job } from "../../src/api/types.ts";
import { columnOf } from "../../src/features/runs/column.ts";

const job = (name: string, state = "passed") => ({ id: name, name, state }) as Job;

test("failed jobs come first, and a matrix is one entry with its failed cells first", () => {
  const items = columnOf([job("lint"), job("test (linux, 1)"), job("e2e (chrome)"), job("test (linux, 2)", "failed"), job("deploy", "timed_out"), job("test (linux, 3)"), job("e2e (firefox)")]);
  assert.deepEqual(
    items.map((item) => (item.kind === "job" ? item.entry.label : [item.name, item.state, item.failed, ...item.cells.map(({ label }) => label)])),
    [["test", "failed", 1, "2", "1", "3"], "deploy", "lint", "e2e (chrome)", "e2e (firefox)"],
  );
});
