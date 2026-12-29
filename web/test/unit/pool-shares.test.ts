import assert from "node:assert/strict";
import { test } from "node:test";
import type { Host, HostView } from "../../src/api/administration.ts";
import { evenly, leftOf, readShare, shareWords, smallest } from "../../src/features/platform/shares.ts";
import { GIB } from "../../src/lib/amounts.ts";

const share = (cores: number, memory: number, disk: number) => ({ cpu_millis: cores * 1000, memory_bytes: memory * GIB, disk_bytes: disk * GIB });
const host = (pool: string, effective: HostView["effective"]) => ({ pool, host: { effective } }) as Host;

test("shares fit the smallest worker of their own pool, whichever has the least of each kind", () => {
  const room = smallest([host("a", share(16, 32, 500)), host("a", share(8, 64, 0)), host("a", share(0, 0, 0)), host("b", share(2, 2, 2))], "a");
  assert.deepEqual(room, share(8, 32, 500));
  assert.deepEqual(smallest([], "a"), { cpu_millis: null, memory_bytes: null, disk_bytes: null });
});

test("what is left counts the others, not the share that is being changed", () => {
  const shares = { acme: share(4, 16, 100), beta: share(2, 8, 100) };
  assert.deepEqual(leftOf(share(8, 32, 500), shares), share(2, 8, 300));
  assert.deepEqual(leftOf(share(8, 32, 500), shares, "acme"), share(6, 24, 400));
});

test("a share needs all three amounts, within what is left", () => {
  const left = share(2, 8, 0);
  assert.deepEqual(readShare({ cpu_millis: "2", memory_bytes: "9", disk_bytes: "1" }, left).problems, { memory_bytes: "The most is 8.", disk_bytes: "Nothing is left." });
  assert.deepEqual(readShare({ cpu_millis: "1.5", memory_bytes: "4", disk_bytes: "" }, share(2, 8, 9)).problems, { disk_bytes: "Enter a number, such as 20 or 0.5." });
  assert.deepEqual(readShare({ cpu_millis: "1.5", memory_bytes: "4", disk_bytes: "20" }, { ...left, disk_bytes: null }).share, share(1.5, 4, 20));
});

test("a pool is divided into whole parts, and into what there is where there is too little", () => {
  assert.deepEqual(evenly(share(8, 32, 200), 3), share(2, 10, 66));
  assert.deepEqual(evenly({ ...share(1, 32, 0), disk_bytes: null }, 2), { ...share(0.5, 16, 0), disk_bytes: null });
});

test("a share is said in whole numbers where it is one", () => {
  assert.equal(shareWords(share(1.5, 8, 0.5)), "1.5 cores, 8 GiB, 512 MiB disk");
});
