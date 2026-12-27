import assert from "node:assert/strict";
import { test } from "node:test";
import { shares } from "../../src/server/shares.ts";

const settle = () => new Promise((resolve) => setImmediate(resolve));

function workload(slots: number) {
  const slot = shares(slots);
  const started: string[] = [];
  const ends: (() => void)[] = [];
  const ask = (caller: string) =>
    slot(caller, () => {
      started.push(caller);
      return new Promise<void>((resolve) => ends.push(resolve));
    });
  return { ask, started, end: (at: number) => ends[at]?.() };
}

test("one caller leaves a slot to the others", async () => {
  const { ask, started } = workload(4);
  for (let i = 0; i < 10; i++) void ask("a");
  await settle();
  assert.deepEqual(started, ["a", "a", "a"]);
  void ask("b");
  await settle();
  assert.deepEqual(started, ["a", "a", "a", "b"]);
});

test("a slot that comes free goes to the first in line who may have it", async () => {
  const { ask, started, end } = workload(3);
  for (const caller of ["a", "a", "b", "a", "b", "c"]) void ask(caller);
  await settle();
  assert.deepEqual(started, ["a", "a", "b"]);
  end(2);
  await settle();
  assert.deepEqual(started.slice(3), ["b"]);
  end(0);
  await settle();
  assert.deepEqual(started.slice(4), ["a"]);
  end(3);
  await settle();
  assert.deepEqual(started.slice(5), ["c"]);
});

test("a read that fails gives its slot back", async () => {
  const slot = shares(2);
  await assert.rejects(slot("a", () => Promise.reject(new Error("no answer"))));
  assert.equal(await slot("a", () => Promise.resolve(1)), 1);
});
