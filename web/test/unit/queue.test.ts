import assert from "node:assert/strict";
import { test } from "node:test";
import type { WaitReason } from "../../src/api/work.ts";
import { byRun, reasonOf } from "../../src/features/queue/reasons.ts";

const waits = (run: string, age_ms: number, reason: WaitReason) => ({ job: "job_1", name: "test", run, repo: "repo_1", age_ms, reason });

test("a reason says what is short, and whether waiting will help", () => {
  assert.deepEqual(reasonOf({ code: "no_matching_worker", cpu_short: 2000, memory_short: 2 ** 30 }), { text: "no worker is large enough: the closest is short of 2 cores and 1.0 GiB of memory", stuck: true });
  assert.deepEqual(reasonOf({ code: "no_matching_worker", cpu_short: 0, memory_short: 0 }).text, "no worker is large enough");
  assert.deepEqual(reasonOf({ code: "runtime_missing", os: "linux", isolation: "microvm" }).text, "no worker offers Linux in a microVM");
  assert.deepEqual(reasonOf({ code: "runtime_missing", os: "windows", isolation: null }).text, "no worker offers Windows");
  assert.equal(reasonOf({ code: "capacity" }).stuck, false);
});

test("a reason this version does not know is shown by its name", () => {
  assert.deepEqual(reasonOf({ code: "moon_phase" }), { text: "moon phase", stuck: false });
});

test("jobs are grouped by run, oldest first, with what needs somebody on top", () => {
  const runs = byRun([
    waits("run_new", 10, { code: "capacity" }),
    waits("run_old", 50, { code: "dependency" }),
    waits("run_old", 90, { code: "dependency" }),
    waits("run_old", 90, { code: "label_missing" }),
  ]);
  assert.deepEqual(runs.map(({ run, age_ms }) => [run, age_ms]), [["run_old", 90], ["run_new", 10]]);
  assert.deepEqual(runs[0]!.reasons.map(({ jobs, stuck }) => [jobs, stuck]), [[1, true], [2, false]]);
});
