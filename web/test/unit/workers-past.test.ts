import assert from "node:assert/strict";
import { test } from "node:test";
import type { WorkerJob, WorkerJobs } from "../../src/api/work.ts";
import { ranOf, troubleOf } from "../../src/features/workers/fleet.ts";
import { boxesOf, pacesOf, pastOf, SPAN_MS } from "../../src/features/workers/past.ts";

const NOW = 1_800_000_000_000;
const MINUTE = 60_000;
/** From and to in minutes before now; null while it runs. */
const job = (name: string, from: number, to: number | null, cores = 2, state: WorkerJob["state"] = to === null ? "running" : "passed"): WorkerJob => ({
  attempt: `att_${name}_${from}`,
  job: `job_${name}`,
  name,
  run: "run_1",
  repository: { tenant: "acme", name: "app" },
  state,
  cpu_millis: cores * 1000,
  memory_bytes: 0,
  from_ms: NOW - from * MINUTE,
  to_ms: to === null ? null : NOW - to * MINUTE,
});
const ran = (jobs: WorkerJob[]): WorkerJobs => ({ worker: { id: "wrk_1", name: "build-1" }, since_ms: NOW - SPAN_MS, now_ms: NOW, jobs, truncated: false, others: { jobs: 0, cpu_millis: 0 } });

test("jobs stand on cores that no other job has at the time", () => {
  const boxes = boxesOf([job("a", 20, 10, 4), job("b", 18, null, 2), job("c", 9, 5, 4), job("d", 8, null, 2)], NOW);
  assert.deepEqual(boxes.map(({ job: { name }, top }) => [name, top]), [["a", 0], ["b", 4], ["c", 0], ["d", 6]]);
  for (const one of boxes) for (const other of boxes) {
    if (one !== other && one.from < other.to && other.from < one.to) assert.ok(one.top + one.cores <= other.top || other.top + other.cores <= one.top);
  }
});

test("a job that began earlier is cut at the edge, and one that ended before it is left out", () => {
  const [long, ...rest] = boxesOf([job("gone", 60, 31), job("long", 60, 15)], NOW);
  assert.equal(rest.length, 0);
  assert.deepEqual([long!.job.name, long!.from, long!.to], ["long", 0, 0.5]);
});

test("the busy cores of a minute are an average over it", () => {
  const { busy, now, ended } = pastOf(ran([job("a", 2, 0.5, 4), job("b", 1, null, 2)]));
  assert.deepEqual(busy.slice(-3), [0, 4, 4]);
  assert.deepEqual(now.map(({ name }) => name), ["b"]);
  assert.equal(ended, 1);
});

test("a machine that loses jobs is named, and one that lost a single job is not", () => {
  const of = (...states: WorkerJob["state"][]) => ranOf({ workers: [{ worker: "w", ok: true, value: ran(states.map((state, i) => job("a", 20 - i, 19 - i, 2, state))) }] }, false, null);
  assert.match(troubleOf("w", of("infra_failed", "passed", "infra_failed"))!, /^2 of its last 3 jobs/);
  assert.equal(troubleOf("w", of("infra_failed", "passed", "failed", "failed")), null);
});

test("a machine is slow only beside others that ran the same jobs", () => {
  const three = (minutes: number) => ["lint", "test", "build"].map((name, i) => job(name, 20 - i, 20 - i - minutes));
  const all = [{ worker: "slow", jobs: three(4) }, { worker: "x", jobs: three(2) }, { worker: "y", jobs: three(2) }];
  assert.deepEqual([...pacesOf(all)], [["slow", 2]]);
  assert.equal(pacesOf([all[0]!, { worker: "x", jobs: three(2) }]).size, 0, "one other run is chance");
  assert.equal(pacesOf([{ worker: "slow", jobs: three(4).slice(1) }, ...all.slice(1)]).size, 0, "two jobs are too few");
});
