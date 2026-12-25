import assert from "node:assert/strict";
import { test } from "node:test";
import { amount, cores, DAY, days, GIB, shown } from "../../src/lib/amounts.ts";

const gib = { unit: GIB, least: GIB / 1000 };

test("a size is read as it was meant or refused, never brought into range", () => {
  assert.deepEqual(amount("20", gib), { ok: true, value: 20 * GIB });
  assert.deepEqual(amount(" 0,5 ", gib), { ok: true, value: GIB / 2 });
  for (const text of ["", "ten", "1e3", "5 GiB", "."]) assert.equal(amount(text, gib).ok, false, text);
  assert.deepEqual(amount("0", gib), { ok: false, error: "The least is 0.001." });
  assert.deepEqual(amount("400", { unit: DAY, least: 1, most: 366 * DAY }), { ok: false, error: "The most is 366." });
  assert.deepEqual(amount("80.5", { unit: 1, least: 1, whole: true }), { ok: false, error: "Enter a whole number." });
  assert.deepEqual(amount("-100", { unit: 1, least: -100, most: 100, whole: true }), { ok: true, value: -100 });
});

test("a stored value nobody touched keeps every byte", () => {
  const current = 10 * GIB + 12_345;
  assert.equal(shown(current, GIB), "10");
  assert.deepEqual(amount("10", { ...gib, current }), { ok: true, value: current });
  assert.deepEqual(amount("11", { ...gib, current }), { ok: true, value: 11 * GIB });
});

test("times and processors in words", () => {
  assert.equal(days(3_600_000), "1 h");
  assert.equal(days(DAY), "1 day");
  assert.equal(days(14 * DAY), "14 days");
  assert.equal(days(1.5 * DAY), "1.5 days");
  assert.equal(cores(1000), "1 core");
  assert.equal(cores(2500), "2.5 cores");
});
