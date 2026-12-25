import assert from "node:assert/strict";
import { test } from "node:test";
import { retryDelay } from "../../src/api/live.ts";

const fault = (retry_after_ms?: number) => ({ status: 429, code: "rate_limited", message: "", retry_after_ms });

test("a wait the controller names is kept and only spread out", () => {
  for (const failures of [0, 5, 50]) {
    assert.equal(retryDelay(fault(1000), failures, 0), 800);
    assert.equal(retryDelay(fault(1000), failures, 1), 1200);
  }
  assert.equal(retryDelay(fault(1), 0, 0.5), 250);
  assert.equal(retryDelay(fault(600_000), 0, 0.5), 15_000);
});

test("without one, waits grow to a bound", () => {
  assert.equal(retryDelay(fault(), 0, 0.5), 500);
  assert.equal(retryDelay(fault(), 3, 0.5), 4000);
  assert.equal(retryDelay(fault(), 99, 0.5), 15_000);
});
