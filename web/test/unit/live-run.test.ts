import assert from "node:assert/strict";
import { test } from "node:test";
import type { Job, Pipeline, Run } from "../../src/api/types.ts";
import { forecast, timeLeft } from "../../src/components/time/forecast.ts";
import { listed, refOf, titleOf } from "../../src/features/runs/names.ts";
import { endedAs, tallyOf } from "../../src/features/runs/said.ts";

const NONE = { queued_ms: null, leased_ms: null, preparing_ms: null, running_ms: null, finalizing_ms: null, terminal_ms: null };
const job = (name: string, state: string, times: Partial<typeof NONE> | object = {}, usual_ms: number | null = 60_000) =>
  ({ id: name, name, state, terminal: ["passed", "failed", "skipped", "canceled"].includes(state), usual_ms, attempt: null, fence: 1, timestamps: { ...NONE, ...times } }) as unknown as Job;
const runOf = (jobs: Job[]) => ({ queued_ms: 1000, jobs }) as unknown as Run;
const needs = (all: Record<string, string[]>) => ({ jobs: Object.entries(all).map(([name, needs]) => ({ name, needs, steps: [] })) }) as unknown as Pipeline;

test("what waits is planned after what it needs", () => {
  const run = runOf([job("lint", "passed", { leased_ms: 1000, terminal_ms: 31_000 }), job("test", "running", { leased_ms: 31_000 }), job("deploy", "blocked", {}, 20_000)]);
  const plans = forecast(run, needs({ lint: [], test: ["lint"], deploy: ["test"] }), 50_000);
  assert.deepEqual([...plans], [["test", { from: 30_000, to: 90_000 }], ["deploy", { from: 90_000, to: 110_000 }]]);
  // Past its usual time a job holds up what waits for it.
  assert.deepEqual(forecast(run, needs({ lint: [], test: ["lint"], deploy: ["test"] }), 100_000).get("deploy"), { from: 100_000, to: 120_000 });
});

test("nothing is planned that is not known", () => {
  const run = runOf([job("a", "failed", { leased_ms: 1000, terminal_ms: 2000 }), job("b", "blocked"), job("c", "queued", {}, null), job("d", "blocked")]);
  assert.equal(forecast(run, needs({ a: [], b: ["a"], c: [], d: ["c"] }), 5000).size, 0);
  assert.equal(forecast(run, null, 5000).size, 0);
});

test("what is left is what is planned, and no number where a job has no plan", () => {
  const all = needs({ lint: [], test: ["lint"], deploy: ["test"] });
  const lint = job("lint", "passed", { leased_ms: 1000, terminal_ms: 31_000 });
  const running = job("test", "running", { leased_ms: 31_000 });
  assert.equal(timeLeft(runOf([lint, running, job("deploy", "blocked", {}, 20_000)]), all, 50_000), 60_000);
  // Two that run at once: the longer one counts.
  assert.equal(timeLeft(runOf([running, job("lint", "running", { leased_ms: 31_000 }, 90_000)]), null, 50_000), 70_000);
  // Past its usual time, only what follows is left.
  assert.equal(timeLeft(runOf([lint, running, job("deploy", "blocked", {}, 20_000)]), all, 100_000), 20_000);
  assert.equal(timeLeft(runOf([lint, running, job("deploy", "blocked", {}, null)]), all, 50_000), null);
  // What needs a failed job takes no time, however little is known of it.
  const failed = job("lint", "failed", { leased_ms: 1000, terminal_ms: 31_000 });
  assert.equal(timeLeft(runOf([failed, job("test", "blocked", {}, null), job("deploy", "blocked", {}, null), job("other", "running", { leased_ms: 31_000 })]), all, 50_000), 40_000);
});

test("a run is called what it is", () => {
  const run = { subject: null, ref: "refs/heads/main", pr: null, pipeline: null, sha: "7f50a3e9aa", repository: { tenant: "acme", name: "app" }, head_ref: null, trigger: "schedule" } as never;
  assert.equal(titleOf(run), "Scheduled run of main");
  assert.equal(titleOf({ ...(run as object), subject: "Fix it" } as never), "Fix it");
  assert.equal(titleOf({ ...(run as object), trigger: "push", pipeline: "nightly" } as never), "Push to main");
  assert.equal(refOf({ ...(run as object), pr: 128 } as never), "#128");
  assert.equal(listed(["a", "b"]), "a and b");
  assert.equal(listed(["a", "b", "c", "d"]), "a, b and 2 more");
  const of = (...states: string[]) => tallyOf(states.map((state) => ({ state })) as never);
  assert.equal(of("failed"), "");
  assert.equal(of("failed", "passed", "passed", "skipped"), " in 1 of 4 jobs, 1 skipped");
  assert.equal(of("allowed_failure", "passed", "skipped"), " in 1 of 3 jobs");
  assert.equal(of("canceled", "passed"), " after 1 of 2 jobs had passed");
  assert.equal(of("allowed_failure", "passed", "skipped"), " in 1 of 3 jobs");
  assert.equal(of("allowed_failure", "failed", "passed"), " in 1 of 3 jobs, 1 allowed to fail");
});

test("how an allowed job ended is its own end before that of a step", () => {
  const step = (outcome: string) => ({ step: { outcome } }) as never;
  assert.equal(endedAs({ failure_class: null, failure: step("timed_out") }), "timed_out");
  assert.equal(endedAs({ failure_class: "execution_timeout", failure: step("failed") }), "timed_out");
  assert.equal(endedAs({ failure_class: "artifact_missing", failure: null }), undefined);
});
