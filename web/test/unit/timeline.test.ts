import assert from "node:assert/strict";
import { test } from "node:test";
import { busyFor, describe, segments, span, ticks, waitsFor } from "../../src/features/runs/timeline.ts";
import { FAILED, LIVE, world } from "../fake/data.ts";
import { office } from "../fake/office.ts";
import { whole } from "../fake/reads.ts";

const NONE = { queued_ms: null, leased_ms: null, preparing_ms: null, running_ms: null, finalizing_ms: null, terminal_ms: null };

test("an unfinished phase reaches to now and never runs backwards", () => {
  const times = { ...NONE, queued_ms: 1000, leased_ms: 3000, running_ms: 9000 };
  assert.deepEqual(segments(times, 12_000), [
    { phase: "waiting", from: 1000, to: 3000 },
    { phase: "preparing", from: 3000, to: 9000 },
    { phase: "running", from: 9000, to: 12_000 },
  ]);
  assert.equal(segments(times, 5000).at(-1)!.to, 9000);
  assert.equal(describe(segments(times, 12_000)), "Waited 2.0 s, prepared 6.0 s, ran 3.0 s.");
  assert.deepEqual(segments(NONE, 5), []);
  assert.equal(describe([]), "");
});

test("a job that never had a machine has no run time", () => {
  assert.equal(busyFor({ ...NONE, queued_ms: 1, terminal_ms: 9 }, 20), null);
  assert.equal(busyFor({ ...NONE, leased_ms: 5, terminal_ms: 9 }, 20), 4);
});

test("a finished run's span ends with its last job, not with now", () => {
  const fake = world(1_800_000_000_000);
  const run = whole(fake, office(), fake.runs.get(FAILED)!.run);
  const { from, to } = span(run, true, 1_900_000_000_000);
  assert.equal(to - from, 204_000);
});

test("axis labels are round and few at every length", () => {
  for (let seconds = 1; seconds < 400_000; seconds = Math.ceil(seconds * 1.3)) {
    const marks = ticks(seconds * 1000);
    assert.ok(marks.length <= 5, `${seconds} s has ${marks.length}`);
    assert.equal(new Set(marks.map(({ label }) => label)).size, marks.length);
  }
  assert.deepEqual(ticks(204_000).map(({ label }) => label), ["1 min", "2 min", "3 min"]);
  assert.deepEqual(ticks(95_000).map(({ label }) => label), ["30 s", "1 min", "1:30"]);
});

test("a blocked job names only what still runs", () => {
  const fake = world();
  const run = whole(fake, office(), fake.runs.get(LIVE)!.run);
  const plan = fake.pipelines.get(LIVE)!;
  const deploy = run.jobs.at(-1)!;
  assert.deepEqual(waitsFor(deploy, run, plan), ["test", "build"]);
  run.jobs[1]!.terminal = true;
  assert.deepEqual(waitsFor(deploy, run, plan), ["build"]);
  assert.deepEqual(waitsFor(deploy, run, null), []);
});
