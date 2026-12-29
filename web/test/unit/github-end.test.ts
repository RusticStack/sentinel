import assert from "node:assert/strict";
import { test } from "node:test";
import type { GithubCheck } from "../../src/api/types.ts";
import { endOf, MISSED_AFTER_MS } from "../../src/components/run/github-end.ts";

const START = 1_767_000_000_000;
const check = (more: Partial<GithubCheck>): GithubCheck => ({ name: "test (macos-15)", app: "GitHub Actions", status: "queued", conclusion: null, started_ms: START, completed_ms: null, url: null, ...more });

test("a check on GitHub whose end was not heard of is not known, and never passed", () => {
  assert.deepEqual(endOf(check({}), START + 1000), ["queued", "Not finished"]);
  assert.deepEqual(endOf(check({ status: "in_progress" }), START + MISSED_AFTER_MS - 1), ["queued", "Not finished"]);
  assert.deepEqual(endOf(check({ status: "in_progress" }), START + MISSED_AFTER_MS), ["warning", "Not known"]);
  assert.deepEqual(endOf(check({ started_ms: null }), START), ["warning", "Not known"]);
});

test("only the word success is shown as passed", () => {
  const ended = (conclusion: string) => endOf(check({ status: "completed", conclusion }), START + 10 * MISSED_AFTER_MS);
  assert.deepEqual(ended("success"), ["passed", "Passed"]);
  for (const other of ["failure", "cancelled", "skipped", "neutral", "stale", "action_required", "a_word_nobody_here_knows"]) assert.notEqual(ended(other)[0], "passed");
});
