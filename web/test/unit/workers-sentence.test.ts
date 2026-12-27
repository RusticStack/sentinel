import assert from "node:assert/strict";
import { test } from "node:test";
import type { Host } from "../../src/api/administration.ts";
import type { Worker } from "../../src/api/work.ts";
import type { Machine } from "../../src/features/workers/machines.ts";
import { sentenceOf } from "../../src/features/workers/sentence.ts";

const machine = (connected: boolean, busy: number, cores: number, host: Partial<Host> | null = null): Machine => ({
  id: `${connected}${busy}${cores}`,
  name: "build",
  arch: "x86_64",
  pool: "default",
  poolKind: "shared",
  connected,
  last_seen_ms: 1,
  software: null,
  work: { draining: false, held: { cpu_millis: busy * 1000, memory_bytes: 0 }, capacity: { cpu_millis: cores * 1000, memory_bytes: 1 } } as Worker,
  host: host as Host | null,
});

test("the workers in one sentence", () => {
  assert.equal(sentenceOf([], 0, true), "No worker is connected, so nothing can run");
  assert.equal(sentenceOf([machine(false, 0, 8)], 2, true), "The only worker is offline, so nothing can run");
  assert.equal(sentenceOf([machine(true, 9, 16), machine(true, 0, 8)], 0, true), "9 of 24 cores are busy");
  // The cores of a machine that is away are not there to be used.
  assert.equal(sentenceOf([machine(true, 9, 16), machine(false, 0, 8)], 1, true), "9 of 16 cores are busy, one worker is offline and one job has nowhere to run");
});

test("a member reads what the own jobs use, and nothing of what the rest does", () => {
  assert.equal(sentenceOf([machine(true, 9, 16)], 0, false), "your jobs use 9 of 16 cores");
  assert.equal(sentenceOf([machine(false, 0, 8)], 0, false), "The only worker is offline, so nothing can run");
});
