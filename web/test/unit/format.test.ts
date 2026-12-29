import assert from "node:assert/strict";
import { test } from "node:test";
import { ago, bytes, clock, count, counter, day, duration, mark, NONE, refName, shortId } from "../../src/lib/format.ts";

test("a duration never reads 60 of a unit", () => {
  assert.equal(duration(59_499), "59 s");
  assert.equal(duration(59_500), "1 min");
  assert.equal(duration(119_600), "2 min");
  assert.equal(duration(3_599_700), "1 h");
  assert.equal(duration(9_949), "9.9 s");
  assert.equal(duration(9_950), "10 s");
  assert.equal(duration(0), "0.0 s");
  assert.equal(duration(204_000), "3 min 24 s");
});

test("a column keeps one form", () => {
  assert.deepEqual([340, 8_400, 9_950, 42_000, 204_000, 3_599_700, 3_730_000].map(clock), ["0.3 s", "8.4 s", "0:10", "0:42", "3:24", "1:00:00", "1:02:10"]);
  assert.equal(clock(null), NONE);
  assert.equal(counter(8_400), "0:08");
  assert.deepEqual([0, 30_000, 300_000, 3_600_000, 5_400_000].map(mark), ["0:00", "0:30", "5:00", "1 h", "1 h 30"]);
});

test("what was not measured is not shown as zero", () => {
  assert.equal(duration(null), NONE);
  assert.equal(duration(undefined), NONE);
  assert.equal(bytes(null), NONE);
  assert.equal(bytes(0), "0 B");
});

test("sizes use binary units", () => {
  assert.equal(bytes(1023), "1023 B");
  assert.equal(bytes(1536), "1.5 KiB");
  assert.equal(bytes(256 * 2 ** 20), "256 MiB");
});

test("a day is written without a zone", () => assert.equal(day("2026-02-03"), "3 Feb 2026"));

test("times", () => {
  const now = Date.UTC(2026, 6, 14, 12);
  assert.equal(ago(now + 5000, now), "just now");
  assert.equal(ago(now - 59_000, now), "just now");
  assert.equal(ago(now - 23.9 * 60_000, now), "23 min ago");
  assert.equal(ago(now - 11 * 3_600_000, now), "11 h ago");
  assert.equal(ago(now - 22 * 3_600_000, now), "yesterday 14:00");
  // Two hours east of Greenwich both its day and its time are others.
  assert.equal(ago(now - 13 * 3_600_000, now, -120), "13 h ago");
  assert.equal(ago(now - 22 * 3_600_000, now, -120), "yesterday 16:00");
  // A few hours are said as hours also when midnight lies between.
  assert.equal(ago(now - 14 * 3_600_000, now - 11 * 3_600_000), "3 h ago");
  assert.equal(ago(now - 48 * 3_600_000, now), "12 Jul, 12:00");
  assert.equal(ago(now - 400 * 86_400_000, now), "9 Jun 2025");
});

test("names", () => {
  assert.equal(count(1, "file"), "1 file");
  assert.equal(count(1200, "file"), "1,200 files");
  assert.equal(refName("refs/heads/feature/x"), "feature/x");
  assert.equal(refName("refs/pull/7/merge"), "refs/pull/7/merge");
  assert.equal(shortId("run_019b4c7e-0001-7000-8000-000000007919"), "run_019b4c7e");
});
