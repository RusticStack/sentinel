import assert from "node:assert/strict";
import { test } from "node:test";
import { cellOf, errorLine, failureGroups, jobsOf, reasonLine } from "../../src/features/runs/failures.ts";
import { FAILED, world } from "../fake/data.ts";
import { office } from "../fake/office.ts";
import { row, whole } from "../fake/reads.ts";
import { UGLY, uglify } from "../fake/ugly.ts";

const state = world();
const books = office();
uglify(state, books);
const listed = (id: string) => row(state, state.runs.get(id)!.run, ["jobs", "failure"]);
const jobs = (id: string) => whole(state, books, state.runs.get(id)!.run).jobs;

test("a job of a matrix is its group and its cell", () => {
  assert.deepEqual(cellOf("test (debian-13, node 20)"), { group: "test", values: "debian-13, node 20" });
  assert.deepEqual(cellOf("test"), { group: "test", values: null });
  assert.deepEqual(cellOf("(odd)"), { group: "(odd)", values: null });
});

test("a list says why a run failed in one line", () => {
  assert.equal(reasonLine(listed(FAILED)), "test, unit tests: assertion `left == right` failed: a retried delivery must not start a second run");
  assert.match(reasonLine(listed(UGLY.matrix))!, /^test, 3 of 32 failed: assertion/);
  assert.match(reasonLine(listed(UGLY.manyFailures))!, /^11 jobs failed, first e2e-cart, playwright: expect\(locator\)\.toHaveText\(expected\) failed$/);
  assert.equal(reasonLine(listed(UGLY.exitCode)), "apply, test: exit code 1");
  assert.equal(reasonLine(listed(UGLY.unread)), null);
});

test("equal failures are one, with every job they hit", () => {
  const matrix = failureGroups(jobs(UGLY.matrix));
  assert.equal(matrix.length, 1);
  assert.equal(matrix[0]!.jobs.length, 3);
  assert.equal(jobsOf(matrix[0]!, jobs(UGLY.matrix)), "3 of 32 test jobs");
  assert.equal(failureGroups(jobs(UGLY.manyFailures)).length, 11);
  const [unread] = failureGroups(jobs(UGLY.unread));
  assert.deepEqual([unread!.pending, unread!.reason], [true, null]);
  assert.equal(failureGroups(jobs(UGLY.workerLost))[0]!.failure_class, "worker_lost");
});

test("an error that no report names is said by its line of the log", () => {
  const given = { page: { frames: [{ seq: 7, step: 0, stream: "stdout", text: "one\n\u001b[31m  error: operation error S3\u001b[0m\n" }] }, after: 6, step: 0 } as never;
  assert.equal(errorLine({ error: { seq: 7, row: 1 }, given }), "operation error S3");
  assert.equal(errorLine({ error: null, given }), null);
  assert.equal(errorLine({ error: { seq: 9, row: 0 }, given }), null);
});
