import assert from "node:assert/strict";
import { test } from "node:test";
import { isFailure, isOver, lookOf, stateLabel } from "../../src/lib/states.ts";

test("an allowed failure looks neither passed nor failed, and it is over", () => {
  assert.equal(lookOf("allowed_failure"), "allowed");
  assert.equal(stateLabel("allowed_failure"), "Failed, allowed");
  assert.deepEqual([isFailure("allowed_failure"), isOver("allowed_failure")], [false, true]);
});
