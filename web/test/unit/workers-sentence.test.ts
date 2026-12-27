import assert from "node:assert/strict";
import { test } from "node:test";
import type { WorkersCount } from "../../src/api/aggregate.ts";
import type { Worker } from "../../src/api/work.ts";
import type { Machine } from "../../src/features/workers/machines.ts";
import { sentenceOf } from "../../src/features/workers/sentence.ts";

const counted = (busy: number, all: number, workers = 1, offline = 0, unfit = 0): WorkersCount => ({ workers, offline, unfit, busy_millis: busy * 1000, all_millis: all * 1000 });
const heldOff = { connected: true, host: null, work: { draining: false, held_off_until_ms: 1 } as Worker } as Machine;

test("the workers in one sentence", () => {
  assert.equal(sentenceOf(counted(0, 0, 0), [], 0, true), "no worker is connected, so nothing can run");
  assert.equal(sentenceOf(counted(0, 0, 1, 1), [], 2, true), "the only worker is offline, so nothing can run");
  assert.equal(sentenceOf(counted(9, 24, 2), [], 0, true), "9 of 24 cores are busy");
  assert.equal(sentenceOf(counted(9, 16, 2, 1), [], 1, true), "9 of 16 cores are busy, one worker is offline and one job has nowhere to run");
  assert.equal(sentenceOf(counted(9, 16, 4, 0, 1), [heldOff], 0, true), "9 of 16 cores are busy, one cannot run jobs and one is held off");
  assert.equal(sentenceOf(null, [], 1, true), "not every worker could be read");
});

test("a member reads what the own jobs use, and nothing of what the rest does", () => {
  assert.equal(sentenceOf(counted(9, 16), [], 0, false), "your jobs use 9 of 16 cores");
});
