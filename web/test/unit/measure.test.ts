import assert from "node:assert/strict";
import { test } from "node:test";
import type { JobShape, RepositorySummary, RunSummary } from "../../src/api/types.ts";
import type { Comparison, FlakyTests } from "../../src/api/work.ts";
import { causeOf, lengthsOf, type Point, pipelinesOf, speedOf, troublesOf, turnOf, waitsOf, withinOf } from "../../src/features/history/measure.ts";
import { comparisonSentence, failuresSentence, flakySentence, repositoriesSentence, speedSentence, standingWords, turnedWords, waitsSentence } from "../../src/features/history/words.ts";
import { branchOf } from "../../src/features/runs/names.ts";

const DAY = Date.UTC(2026, 11, 14);
let n = 0;
const run = (state: string, jobs: JobShape[] = [], extra: Partial<RunSummary> = {}): RunSummary =>
  ({ id: `run_${++n}`, sha: `${n}`, state, jobs, created_ms: DAY + n * 1000, queued_ms: 0, finished_ms: 60_000, pr: null, ref: "refs/heads/main", head_ref: null, pipeline: null, failure: null, repository: { tenant: "acme", name: "app" }, ...extra }) as unknown as RunSummary;
const points = (...lengths: number[]): Point[] => lengths.map((seconds) => ({ run: run("passed"), ms: seconds * 1000 }));
const times = <T>(count: number, of: (i: number) => T) => Array.from({ length: count }, (_, i) => of(i));

test("a change that lasts is found where it began, and scatter is none", () => {
  const turned = turnOf(points(...times(30, (i) => 120 + (i % 5)), ...times(12, (i) => 160 + (i % 5))))!;
  assert.deepEqual([turned.index, turned.before, turned.after, turned.by], [30, 122_000, 161_000, 39_000]);
  assert.equal(turnOf(points(...times(60, (i) => 120 + ((i * 37) % 50)))), null);
  // One slow run is an outlier, and so are the last few.
  assert.equal(turnOf(points(...times(30, () => 120), 900)), null);
  assert.equal(turnOf(points(...times(30, () => 120), ...times(5, () => 160))), null);
  // Nobody would call three seconds a change.
  assert.equal(turnOf(points(...times(20, () => 20), ...times(20, () => 23))), null);
  assert.equal(turnOf([]), null);
});

test("is it getting slower, in one sentence", () => {
  const slower = points(...times(20, () => 120), ...times(20, () => 167));
  assert.equal(speedSentence("acme/app", slower, turnOf(slower)), "acme/app takes 2 min 47 s, 47 s longer since 14 Dec");
  const same = points(...times(20, () => 120));
  assert.equal(speedSentence("acme/app", same, turnOf(same)), "acme/app takes 2 min, as long as before");
  assert.equal(speedSentence("acme/app", points(120), null), "acme/app takes 2 min");
  assert.equal(speedSentence("acme/app", [], null), "acme/app has not passed in these runs");
  const jobs = speedOf(Array.from({ length: 40 }, (_, i) => (i < 20 ? 100 : 150)).map((seconds) => run("passed", [["test", "passed", 0, 0, 5000, seconds * 1000], ["lint", "passed", 0, 0, 1000, 30_000]])));
  assert.equal(turnedWords(jobs), "test got 50 s longer");
  assert.equal(jobs[0]!.median, 150_000);
});

test("the job that got longer names the run, not the wait beside it", () => {
  // The run before the change waited, so that the runs seem to have turned one sooner.
  const runs = times(40, (i) => run("passed", [["test", "passed", 0, i === 19 ? 60_000 : 0, null, (i === 19 ? 60_000 : 0) + (i < 20 ? 100_000 : 150_000)]], { finished_ms: i === 19 ? 160_000 : i < 20 ? 100_000 : 150_000 }));
  const whole = turnOf(lengthsOf(runs))!;
  assert.deepEqual([whole.at.run, causeOf(whole, speedOf(runs), runs).at.run], [runs[19], runs[20]]);
  assert.equal(causeOf(whole, [], runs), whole);
});

test("jobs are measured from their worker on, when they passed, slowest first", () => {
  const jobs = speedOf([
    run("failed", [["lint", "passed", 0, 1000, 3000, 31_000], ["test", "failed", 31_000, 32_000, 33_000, 34_000]]),
    run("passed", [["lint", "passed", 0, 1000, 3000, 21_000], ["test", "passed", 21_000, 22_000, 30_000, 122_000]]),
    // Not of this round, and one that did not say when its steps began.
    run("passed", [["lint", "passed", null, null, null, null], ["test", "passed", 0, 0, null, 100_000]]),
  ]);
  assert.deepEqual(jobs.map(({ name, points: of, median, within, ready }) => [name, of.length, median, within, ready]), [["test", 2, 100_000, 100_000, 8000], ["lint", 2, 20_000, 30_000, 2000]]);
  assert.equal(lengthsOf([run("failed"), run("passed"), run("allowed_failure"), run("active", [], { finished_ms: null })]).length, 2);
  assert.deepEqual(pipelinesOf([run("passed"), run("passed", [], { pipeline: "nightly" }), run("passed")]), [null, "nightly"]);
  assert.equal(withinOf(times(20, (i) => i + 1), 0.95), 19);
});

test("a wait is the time between being able to start and having a worker", () => {
  const waits = waitsOf(times(20, (i) => run("passed", [["lint", "passed", 0, 1000, null, 5000], ["test", "passed", 5000, 5000 + (i > 17 ? 90_000 : 2000), null, 9000], ["late", "queued", 9000, null, null, null]])));
  assert.deepEqual([waits.count, waits.long, waits.median, waits.jobs.map(({ name }) => name)], [40, 2, 1000, ["test", "lint"]]);
  assert.equal(waits.jobs[0]!.longest.ms, 90_000);
  assert.equal(waits.runs[0]!.ms, 2000);
  assert.equal(waitsSentence("acme/app", { ...waits, within: 90_000 }), "Jobs of acme/app wait 1.0 s for a worker, one in 20 longer than 1 min 30 s");
  assert.equal(waitsSentence("acme/app", waits), "Jobs of acme/app hardly wait: 19 of 20 start within 2.0 s");
  assert.equal(waitsSentence("acme/app", waitsOf([])), "No job of acme/app has started yet");
});

test("equal failures are one, and each says since when and whether it is over", () => {
  const failed = (job: string, group: string | null, extra: Partial<RunSummary> = {}) => run("failed", [[job, "failed", 0, 0, 0, 1]], { failure: group ? ({ job: { id: "job_1", name: job }, group, failed_jobs: 1 } as RunSummary["failure"]) : null, ...extra });
  const passed = (job: string, extra?: Partial<RunSummary>) => run("passed", [[job, "passed", 0, 0, 0, 1]], extra);
  const [good, first] = [passed("build"), failed("build", "link")];
  const runs = [failed("lint", "fence", { pr: 7, head_ref: "x" }), failed("test", "twice"), passed("test"), failed("test", "twice"), passed("test"), failed("pack", "disk"), passed("pack"), good, first, failed("build", "link"), failed("build", null), passed("test", { ref: "refs/heads/other" })];
  const found = new Map(troublesOf(runs, branchOf).map((each) => [each.key, each]));
  assert.deepEqual([...found.keys()].slice(0, 2), ["build link", "test twice"]);
  assert.deepEqual(found.get("build link")!.standing, { is: "failing", branch: "main", since: first, before: good, times: 3 });
  assert.deepEqual(found.get("test twice")!.standing, { is: "returning", branch: "main", times: 2 });
  assert.equal(found.get("pack disk")!.standing.is, "over");
  assert.deepEqual(standingWords(found.get("lint fence")!.standing), { text: "Only in pull request #7", open: false });
  // One without a known reason still counts.
  assert.equal(found.get("build failed")!.runs.length, 1);
  assert.equal(failuresSentence(runs, [...found.values()]), "7 of the last 12 runs failed, most often in build");
  assert.equal(failuresSentence([run("passed")], []), "The only run that ended has passed");
  assert.equal(failuresSentence([run("allowed_failure")], []), "The only run that ended has an allowed failure");
  assert.equal(failuresSentence([run("canceled")], []), "No run has ended yet");
});

test("what the other pages say on top", () => {
  const of = (name: string, usual_ms: number | null, change_ms: number | null) => ({ repository: { tenant: "acme", name }, usual_ms, change_ms }) as RepositorySummary;
  const [app, web] = [of("app", 180_000, 40_000), of("web", 60_000, 1000)];
  assert.equal(repositoriesSentence([app, web], 31, [app]), "one of 31 repositories is slower than the week before: app");
  assert.equal(repositoriesSentence([web], 2, []), "None of 2 repositories is slower than the week before");
  assert.equal(repositoriesSentence([of("new", null, null)], 1, []), "No repository has run often enough to compare yet");
  const flaky = (tests: number, days: number) => flakySentence({ tests: Array(tests).fill(null), window: { days } } as unknown as FlakyTests, 100);
  assert.deepEqual([flaky(0, 30), flaky(1, 7), flaky(100, 30)], ["No flaky test in 30 days", "1 flaky test in 7 days", "At least 100 flaky tests in 30 days"]);
  const compared = (before: number, after: number) => comparisonSentence({ job: "test", base: { present: true, total_ns: before * 1e9 }, head: { present: true, total_ns: after * 1e9 } } as Comparison);
  assert.equal(compared(120, 167), "test took 2 min 47 s, 47 s longer than before");
  assert.equal(compared(120, 121), "test took 2 min 1 s, about as long as before");
});
