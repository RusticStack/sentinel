import assert from "node:assert/strict";
import { test } from "node:test";
import { compared, overUsual } from "../../src/features/runs/compare.ts";
import { cacheLines, unstoredText } from "../../src/features/runs/cache-lines.ts";

test("only a difference that somebody would notice is one", () => {
  assert.equal(compared(204_000, 170_000), "34 s longer than usual");
  assert.equal(compared(136_000, 170_000), "34 s shorter than usual");
  assert.equal(compared(179_000, 170_000), "as usual", "nine seconds");
  assert.equal(compared(1_020_000, 1_000_000), "as usual", "two in a hundred");
  assert.equal(compared(204_000, null), null);
  assert.equal(overUsual(null, 170_000), null);
  assert.equal(overUsual(100_000, 170_000), null);
});

test("a cache is one line over all jobs, the missed ones first", () => {
  const used = (name: string, outcome: string, bytes: number | null) => ({ attempt: "a", present: true as const, image_present: true, caches: [{ name, outcome, bytes }] });
  assert.deepEqual(cacheLines([used("cargo", "hit", 5), used("pnpm", "hit", 7), used("pnpm", "wrong_key", null), { attempt: "b", present: false }]), [
    { name: "pnpm", jobs: 2, missed: 1, bytes: 7, why: "wrong_key", unstored: null },
    { name: "cargo", jobs: 1, missed: 0, bytes: 5, why: null, unstored: null },
  ]);
  assert.equal(cacheLines([used("cargo", "hit", null)])[0]!.bytes, null);
  const slow = { attempt: "c", present: true as const, image_present: true, caches: [{ name: "target", outcome: "hit", publish: "too_slow" }] };
  assert.deepEqual(cacheLines([used("cargo", "hit", 5), slow]).map(({ name, unstored }) => [name, unstored]), [["target", "too_slow"], ["cargo", null]], "what was not stored comes before what is well");
  assert.equal(unstoredText("incomplete"), "it holds something that cannot be kept");
});
