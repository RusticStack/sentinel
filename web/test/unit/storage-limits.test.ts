import assert from "node:assert/strict";
import { test } from "node:test";
import type { StorageLimits, StoragePolicy } from "../../src/api/administration.ts";
import { limitTexts, readLimits } from "../../src/features/storage/policy.ts";
import { DAY, GIB } from "../../src/lib/amounts.ts";

const NOTHING: StoragePolicy = { quota_bytes: null, log_retention_ms: null, artifact_retention_ms: null, soft_percent: null, hard_percent: null };
const ABOVE: StorageLimits = { tenant_quota_bytes: 100 * GIB, repo_quota_bytes: 0, log_retention_ms: 14 * DAY, artifact_retention_ms: 90 * DAY, soft_percent: 80, hard_percent: 100 };
const saved = (policy: StoragePolicy, change = {}, repository = false) => readLimits({ ...limitTexts(policy), ...change }, policy, ABOVE, repository);

test("saving what is shown changes nothing", () => {
  const own: StoragePolicy = { quota_bytes: 7 * GIB + 11, log_retention_ms: 3_600_000, artifact_retention_ms: 30 * DAY, soft_percent: 70, hard_percent: 90 };
  assert.deepEqual(saved(own), { body: { quota_bytes: 7 * GIB + 11, log_retention_secs: 3600, artifact_retention_secs: 30 * 86_400, soft_percent: 70, hard_percent: 90 }, problems: {} });
});

test("no limit is stored as 0, and saying nothing as null", () => {
  assert.equal(limitTexts({ ...NOTHING, quota_bytes: 0 }).choice, "none");
  assert.equal(saved({ ...NOTHING, quota_bytes: 0 }).body.quota_bytes, 0);
  assert.equal(limitTexts(NOTHING).choice, "inherit");
  assert.equal(saved(NOTHING).body.quota_bytes, null);
});

test("a typed 0 is refused, not taken for either of them", () => {
  const { problems } = saved(NOTHING, { choice: "own", quota: "0", logs: "0", artifacts: "0", soft: "0" });
  assert.deepEqual(Object.keys(problems).sort(), ["artifacts", "logs", "quota", "soft"]);
});

test("a repository cannot have more than its organization, and has no thresholds", () => {
  const { body, problems } = saved(NOTHING, { choice: "own", quota: "101", logs: "15" }, true);
  assert.deepEqual(problems, { quota: "The most is 100.", logs: "The most is 14." });
  assert.equal("soft_percent" in body, false);
  assert.deepEqual(saved(NOTHING, { logs: "15" }).problems, {});
});

test("the warning comes before the refusal", () => {
  assert.deepEqual(Object.keys(saved(NOTHING, { soft: "80", hard: "70" }).problems), ["soft"]);
});
