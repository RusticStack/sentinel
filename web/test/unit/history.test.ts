import assert from "node:assert/strict";
import { test } from "node:test";
import type { RepositoryMatches } from "../../src/api/work.ts";
import { around, covered, foundSentence, joined, searchPath } from "../../src/features/history/matches.ts";
import { changeOf, nanos } from "../../src/features/history/phases.ts";
import { attemptOf, repositoryOf, textOf, windowOf } from "../../src/features/history/query.ts";

const found = (over: Partial<RepositoryMatches> = {}): RepositoryMatches => ({ matches: [], attempts_scanned: 10, scanned_bytes: 1024, expired_attempts: 0, missing_logs: 0, runs_in_window: 5, next: null, complete: true, ...over });

test("what the controller would refuse is dropped from the address", () => {
  assert.deepEqual(repositoryOf({ repo: "acme/app" }), { repo: "acme/app", tenant: "acme", name: "app" });
  for (const repo of ["acme", "acme/", "a/b/c", "../etc/passwd", ["acme/app"]]) assert.equal(repositoryOf({ repo }), null);
  assert.equal(windowOf({ runs: "50" }, "runs", ["50"], "20"), "50");
  assert.equal(windowOf({ runs: "5000" }, "runs", ["50"], "20"), "20");
  assert.equal(attemptOf({ base: "run_1" }, "base"), null);
  // 200 characters, 400 bytes.
  assert.equal(textOf({ q: "é".repeat(200) }, "q", 256), "");
});

test("a change has its sign in the text, and one that was not measured none", () => {
  assert.equal(changeOf(2e9, 8e9), "+2.0 s (+25%)");
  assert.equal(changeOf(-2e9, 8e9), "−2.0 s (−25%)");
  assert.equal(changeOf(100, 8e9), "no change");
  assert.equal(changeOf(-4e7, 3e9), "no change", "not −0.0 s");
  assert.equal(changeOf(undefined, 8e9), "—");
  assert.equal(changeOf(2e9, undefined), "+2.0 s");
  assert.equal(nanos(undefined), "—");
  assert.equal(nanos(0), "0.0 s");
});

test("a search goes on where the last answer stopped", () => {
  const next = { run: "run_1", attempt: "att_1", after: 7, carry: "ff", runs: 3 };
  assert.equal(searchPath("/r", "a b", "20", null), "/r/logs/search?q=a+b&runs=20");
  assert.equal(searchPath("/r", "a b", "20", next), "/r/logs/search?q=a+b&runs=3&run=run_1&attempt=att_1&after=7&carry=ff");
  const both = joined(found({ next, complete: false }), found({ expired_attempts: 2 }));
  assert.equal(both.attempts_scanned, 20);
  assert.equal(both.complete, true);
  assert.equal(both.next, null);
});

test("logs that could not be searched are named", () => {
  assert.equal(foundSentence(found()), "No line found");
  assert.equal(foundSentence(found({ complete: false })), "No line found yet");
  assert.equal(covered(found()), "Searched all 10 logs (1.0 KiB) of the newest 5 runs.");
  assert.match(covered(found({ complete: false, expired_attempts: 1 })), /^So far searched 9 logs .* 1 log could not be searched/);
});

test("a match is marked where it first is", () => {
  assert.deepEqual(around("a panic, a panic", "panic"), ["a ", "panic", ", a panic"]);
  assert.deepEqual(around("nothing", "panic"), ["nothing", "", ""]);
});
