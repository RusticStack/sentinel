import assert from "node:assert/strict";
import { test } from "node:test";
import { isFailure, isOver, lookOf, stateLabel } from "../../src/lib/states.ts";

test("an allowed failure looks neither passed nor failed, and it is over", () => {
  assert.equal(lookOf("allowed_failure"), "allowed");
  assert.equal(stateLabel("allowed_failure"), "Failed, allowed");
  assert.deepEqual(["failed", "out_of_memory", "timed_out", "signaled"].map((how) => stateLabel("allowed_failure", how)), ["Failed, allowed", "Out of memory, allowed", "Timed out, allowed", "Killed by a signal, allowed"]);
  assert.equal(stateLabel("failed", "out_of_memory"), "Failed");
  assert.deepEqual([isFailure("allowed_failure"), isOver("allowed_failure")], [false, true]);
});
