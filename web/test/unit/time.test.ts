import assert from "node:assert/strict";
import { test } from "node:test";
import { axisFor, marksOf, place } from "../../src/components/time/axis.ts";
import { busyAtOnce, lanesOf, outline } from "../../src/components/time/lanes.ts";
import { mark } from "../../src/lib/format.ts";

const MINUTE = 60_000;

test("an axis holds what it is for, on few round steps", () => {
  for (let ms = 300; ms < 90 * 3_600_000; ms = Math.ceil(ms * 1.31)) {
    for (const ticks of [5, 8]) {
      const axis = axisFor([ms], { ticks });
      const marks = marksOf(axis);
      assert.ok(axis.axis >= ms, `${ms} does not fit`);
      assert.ok(marks.length <= ticks, `${ms} has ${marks.length} marks`);
      assert.equal(new Set(marks.map(mark)).size, marks.length);
      assert.equal(axis.axis % axis.step, 0);
    }
  }
  assert.deepEqual(axisFor([204_000]), { axis: 210_000, step: 30_000 });
  assert.deepEqual(axisFor([40 * MINUTE], { ticks: 5 }), { axis: 50 * MINUTE, step: 10 * MINUTE });
});

test("one long run does not press a list flat", () => {
  const runs = [...Array<number>(18).fill(3 * MINUTE), 4 * MINUTE, 60 * MINUTE];
  assert.equal(axisFor(runs, { cover: 0.9, ticks: 5 }).axis, 4 * MINUTE);
  assert.equal(axisFor(runs, { ticks: 5 }).axis, 75 * MINUTE);
  assert.equal(axisFor([60 * MINUTE], { cover: 0.9 }).axis, 70 * MINUTE, "a single run is always covered");
  assert.ok(axisFor([]).axis > 0);
});

test("a place stays on the axis", () => {
  assert.equal(place(-5, 100), "0%");
  assert.equal(place(33.33333, 100), "33.333%");
  assert.equal(place(400, 100), "100%");
});

test("a silhouette counts what ran at once, and a short job is seen", () => {
  const lanes = lanesOf([
    ["a", "passed", 0, 0, 10, 50],
    ["b", "failed", 0, 40, 41, 80],
    ["blink", "passed", 0, 90, 90, 90],
    ["never", "skipped", null, null, null, null],
    ["open", "running", 0, 70, 71, null],
  ]);
  const [rest, apart] = busyAtOnce(lanes, 100, 10, 100, 2, ({ look }) => (look === "failed" ? 1 : 0));
  assert.deepEqual(rest, [1, 1, 1, 1, 1, 0, 0, 1, 1, 2]);
  assert.deepEqual(apart, [0, 0, 0, 0, 1, 1, 1, 1, 0, 0]);
  assert.equal(outline([1, 1, 0, 2], [0, 0, 0, 1], 3), "M0 3H2V2H0ZM3 2H4V0H3Z");
});
