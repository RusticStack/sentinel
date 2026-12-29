import assert from "node:assert/strict";
import { test } from "node:test";
import { barOf, cellLabels, countOf, neededBy, type Row, rowsOf, spansOf, togetherAs, visible } from "../../src/components/time/rows.ts";
import { FAILED, FAILED_ATTEMPT, LIVE, world } from "../fake/data.ts";
import { office } from "../fake/office.ts";
import { whole } from "../fake/reads.ts";
import { UGLY, uglify } from "../fake/ugly.ts";

const state = world();
const books = office();
uglify(state, books);
const run = (id: string) => whole(state, books, state.runs.get(id)!.run);
const plan = (id: string) => state.pipelines.get(id)!;
const job = (rows: Row[], name: string) => rows.find((row) => row.kind === "job" && row.job.name === name) as Row & { kind: "job" };

test("a job stands where it was measured, and its parts follow each other", () => {
  const failed = run(FAILED);
  const bar = barOf(failed.jobs[1]!, failed.queued_ms);
  assert.deepEqual([bar.ready, bar.start, bar.work, bar.wrap, bar.end], [39_000, 40_000, 52_000, 118_000, 121_000]);
  const parts = spansOf(bar, state.steps.get(FAILED_ATTEMPT)!, []).map(({ name, from, to }) => [name, from, to]);
  assert.deepEqual(parts, [
    ["wait for a worker", 39_000, 40_000],
    ["setup", 40_000, 52_000],
    ["prepare", 52_000, 55_200],
    ["unit tests", 55_200, 117_600],
    ["report", null, null],
    ["caches and artifacts", 118_000, 121_000],
  ]);
});

test("the steps are known before they are reported, without a time", () => {
  const live = run(LIVE);
  const spans = spansOf(barOf(live.jobs[1]!, live.queued_ms), null, ["prepare", "unit tests"]);
  assert.deepEqual(spans.slice(2).map(({ name, from, outcome }) => [name, from, outcome]), [["prepare", null, null], ["unit tests", null, null]]);
});

test("what a job took in an earlier round is not in this one", () => {
  const again = run(FAILED);
  again.queued_ms += 3_600_000;
  assert.equal(barOf(again.jobs[0]!, again.queued_ms).end, null);
  assert.equal(job(rowsOf(again, null, new Map()), "lint").note, "From an earlier round");
});

test("a job without a bar says why", () => {
  const rows = rowsOf(run(FAILED), plan(FAILED), new Map());
  assert.equal(job(rows, "deploy-to-staging-environment").note, "Skipped, needed test");
  assert.equal(job(rowsOf(run(LIVE), plan(LIVE), new Map()), "deploy-to-staging-environment").note, "Waits for test and build");
  assert.equal(job(rowsOf(run(FAILED), null, new Map()), "deploy-to-staging-environment").note, "Skipped");
  assert.equal(job(rowsOf(run(UGLY.matrix), plan(UGLY.matrix), new Map()), "integration").note, "Skipped, needed test");
});

test("a matrix is one row that lists what failed first, a page at a time", () => {
  const rows = rowsOf(run(UGLY.matrix), plan(UGLY.matrix), new Map());
  assert.equal(rows.length, 9);
  const group = rows.find((row) => row.kind === "group")!;
  assert.deepEqual([group.jobs.length, group.failed, group.state], [32, 3, "failed"]);
  assert.deepEqual(group.children!.slice(0, 4).map((row) => row.kind === "job" && row.job.state), ["failed", "failed", "failed", "passed"]);
  const more = group.children!.at(-1)!;
  assert.deepEqual([group.children!.length, more.kind === "more" && more.left], [9, 24]);
  assert.equal(visible(rows, new Set([group.value])).length, 18);
  const all = rowsOf(run(UGLY.matrix), null, new Map(), { shown: { test: 40 } }).find((row) => row.kind === "group")!;
  assert.equal(all.children!.length, 32);
});

test("a filter keeps the jobs that fit, of a matrix too", () => {
  const { jobs } = run(UGLY.matrix);
  assert.deepEqual((["all", "failed", "running", "not-run"] as const).map((filter) => countOf(jobs, filter)), [40, 3, 0, 4]);
  const rows = rowsOf(run(UGLY.matrix), null, new Map(), { filter: "failed" });
  assert.deepEqual([rows.length, rows[0]!.children!.length], [1, 3]);
});

test("a cell is named by what tells it from the others", () => {
  assert.deepEqual(cellLabels(["test (linux, node 20)", "test (linux, node 22)"]), ["node 20", "node 22"]);
  assert.deepEqual(cellLabels(["test (a)", "test (a)"]), ["a", "a"]);
  assert.deepEqual(cellLabels(["test (linux, 1/3)", "test (mac, 2/3)", "test (linux, 3/3)"]), ["1/3, linux", "2/3, mac", "3/3, linux"]);
});

test("a job hangs on the last of those it needed", () => {
  const needed = neededBy(run(FAILED), plan(FAILED));
  const [lint, , build] = run(FAILED).jobs;
  assert.deepEqual([needed.get(build!.id)?.job.id, needed.get(build!.id)?.at], [lint!.id, 39_000]);
  assert.equal(needed.has(lint!.id), false);
});

test("a matrix with an allowed failure in it does not look passed", () => {
  const of = (...states: string[]) => togetherAs(states.map((state) => ({ state })) as never);
  assert.equal(of("passed", "allowed_failure", "passed"), "allowed_failure");
  assert.equal(of("allowed_failure", "failed"), "failed");
  assert.equal(of("skipped", "passed"), "passed");
});
