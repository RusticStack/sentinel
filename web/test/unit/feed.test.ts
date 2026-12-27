import assert from "node:assert/strict";
import { test } from "node:test";
import type { Loaded } from "../../src/api/loaded.ts";
import type { RunSummary } from "../../src/api/types.ts";
import { byDay, endOfPath, noteOf, overBy, titleOf } from "../../src/features/feed/describe.ts";
import { isMatch, parseRunsFilter, searchOf } from "../../src/features/feed/query.ts";
import { readRuns } from "../../src/features/feed/read.ts";

const row = (extra: Partial<RunSummary> = {}): RunSummary => ({
  ...{ id: "run_1", repository: { tenant: "acme", name: "app" }, sha: "013c6ef7777777777777", ref: "refs/heads/main", head_ref: null, pr: null, subject: "Retry deliveries", author: "Priya Raman" },
  ...{ created_ms: 1000, queued_ms: 1000, started_ms: 1000, finished_ms: 61_000, usual_ms: null, state: "passed", trigger: "push", pipeline: null, jobs: [], failure: null },
  ...extra,
});

/** A controller that answers with `answers` in turn and keeps what it was asked. */
function asked(...answers: { runs: RunSummary[]; next?: string | null }[]) {
  const paths: string[] = [];
  const read = async <T,>(path: string): Promise<Loaded<T>> => {
    paths.push(path);
    if (path.startsWith("/api/v1/queue")) return { ok: true, value: { jobs: [], total: 0, truncated: false, placement_paused: null } as T };
    return { ok: true, value: { next: null, ...(answers.shift() ?? { runs: [] }) } as T };
  };
  return { paths, read };
}

test("the filter of the address keeps only what makes sense", () => {
  assert.deepEqual(JSON.parse(JSON.stringify(parseRunsFilter({ repository: "acme/app", state: "failed", q: " #12 ", mine: "1", run: "run_1" }))), { repository: "acme/app", state: "failed", q: "#12", mine: true, run: "run_1" });
  assert.deepEqual(JSON.parse(JSON.stringify(parseRunsFilter({ repository: "../../etc", state: "green", after: "../../me", q: "  ", run: "x", mine: "yes" }))), { mine: false });
  assert.equal(parseRunsFilter({ repository: ["a/b", "c/d"] }).repository, undefined);
});

test("a search is a number, a commit or text", () => {
  assert.deepEqual(searchOf("#482"), { by: "pr", number: 482 });
  assert.deepEqual(searchOf("013C6EF"), { by: "sha", prefix: "013c6ef" });
  assert.deepEqual(searchOf("482"), { by: "text", text: "482" });
  assert.ok(isMatch(row({ pr: 482 }), "#482") && !isMatch(row({ pr: 4820 }), "#482"));
  assert.ok(isMatch(row(), "priya retry") && !isMatch(row(), "priya cache"));
});

test("a search goes to the list that knows it, and says when it only saw the newest runs", async () => {
  const number = asked({ runs: [row({ pr: 12 })] });
  const found = await readRuns(number.read, { repository: "acme/app", q: "#12" }, null);
  assert.deepEqual(number.paths, ["/api/v1/tenants/acme/repos/app/runs?limit=50&include=jobs%2Cfailure&pr=12"]);
  assert.ok(found.ok && found.value.among === null);

  const branch = asked({ runs: [row()] });
  await readRuns(branch.read, { q: "main", state: "passed" }, "acme");
  assert.deepEqual(branch.paths, ["/api/v1/runs?limit=50&include=jobs%2Cfailure&state=passed&branch=main&tenant=acme"]);

  const words = asked({ runs: [] }, { runs: [row(), row({ id: "run_2", subject: "Something else" })] });
  const text = await readRuns(words.read, { q: "deliveries" }, null);
  assert.equal(words.paths.length, 2);
  assert.ok(text.ok && text.value.among === 2 && text.value.runs.length === 1);
});

test("a page of several states leaves out what one of its lists has not reached", async () => {
  const failed = [row({ id: "run_f1", created_ms: 900, state: "failed" }), row({ id: "run_f2", created_ms: 500, state: "failed" })];
  const timedOut = [row({ id: "run_t1", created_ms: 800, state: "timed_out" }), row({ id: "run_t2", created_ms: 100, state: "timed_out" })];
  // The failed runs go on below 500, so what is older may have some in between.
  const { read } = asked({ runs: failed, next: "500.run_f2" }, { runs: timedOut }, { runs: [] });
  const page = await readRuns(read, { state: "failed" }, null);
  assert.ok(page.ok);
  assert.deepEqual(page.value.runs.map(({ id }) => id), ["run_f1", "run_t1", "run_f2"]);
  assert.equal(page.value.next, "500.run_f2");
});

test("a run says why it did not pass, and nothing it does not know", () => {
  assert.equal(noteOf(row(), undefined), null);
  assert.equal(noteOf(row({ state: "failed", jobs: [["lint", "passed", 0, 1, 2, 3], ["test", "failed", 0, 1, 2, 3]] }), undefined), "test failed");
  assert.equal(noteOf(row({ state: "canceled", jobs: [["test", "canceled", 0, 1, 2, 3], ["build", "canceled", 0, null, null, 3]] }), undefined), "Stopped in test");
  assert.equal(noteOf(row({ state: "canceled", jobs: [["test", "canceled", 0, null, null, 3]] }), undefined), "Canceled before it began");
  assert.equal(noteOf(row({ state: "pending" }), "image: no worker is large enough"), "image: no worker is large enough");
  assert.equal(titleOf(row({ subject: null })), "Run of main");
  assert.equal(titleOf(row({ subject: null, ref: null })), "Run of app");
});

test("slower than usual starts at a tenth and ten seconds", () => {
  assert.equal(overBy(69_000, 60_000), null);
  assert.equal(overBy(609_000, 600_000), null);
  assert.equal(overBy(71_000, 60_000), 11_000);
  assert.equal(overBy(71_000, null), null);
});

test("runs stand under their day on the reader's clock", () => {
  const noon = Date.UTC(2026, 11, 27, 12);
  const at = (hours: number, extra: Partial<RunSummary> = {}) => row({ id: `run_${hours}`, created_ms: noon - hours * 3_600_000, ...extra });
  const labels = (zone: number) => byDay([at(0, { state: "active" }), at(1), at(13), at(40)], noon, zone).map(({ label, runs }) => `${label} ${runs.length}`);
  assert.deepEqual(labels(0), ["Now 1", "Earlier today 1", "Yesterday 1", "Friday, 25 December 1"]);
  // Two hours east of Greenwich the run of 23:00 was today's.
  assert.deepEqual(labels(-120), ["Now 1", "Earlier today 2", "Friday, 25 December 1"]);
});

test("a path keeps its end", () => {
  assert.equal(endOfPath("src/app.ts", 34), "src/app.ts");
  assert.equal(endOfPath("packages/checkout/src/server/handlers/notification.handler.test.ts", 40), "…/handlers/notification.handler.test.ts");
});
