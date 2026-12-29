import assert from "node:assert/strict";
import { test } from "node:test";
import type { Loaded } from "../../src/api/loaded.ts";
import type { RunSummary } from "../../src/api/types.ts";
import { noteOf, restsOnApproval } from "../../src/features/feed/describe.ts";
import { byNumber, isMatch, parseRunsFilter, searchOf } from "../../src/features/feed/query.ts";
import { readRuns } from "../../src/features/feed/read.ts";

const row = (extra: Partial<RunSummary> = {}): RunSummary => ({
  ...{ id: "run_1", number: 1, repository: { tenant: "acme", name: "app" }, sha: "013c6ef7777777777777", ref: "refs/heads/main", head_ref: null, pr: null, subject: "Retry deliveries", author: "Priya Raman" },
  ...{ created_ms: 1000, queued_ms: 1000, started_ms: 1000, finished_ms: 61_000, usual_ms: null, state: "passed", trigger: "push", pipeline: null, waits_for_approval: false, jobs: [], failure: null },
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
  assert.deepEqual(JSON.parse(JSON.stringify(parseRunsFilter({ repository: "acme/app", state: "failed", q: " #12 ", mine: "1", event: "merge_group", branch: "release/2", pipeline: "nightly" }))), { repository: "acme/app", state: "failed", branch: "release/2", pipeline: "nightly", event: "merge_group", q: "#12", mine: true });
  assert.deepEqual(JSON.parse(JSON.stringify(parseRunsFilter({ repository: "../../etc", state: "green", after: "../../me", q: "  ", run: "x", mine: "yes" }))), { mine: false });
  assert.equal(parseRunsFilter({ repository: ["a/b", "c/d"] }).repository, undefined);
});

test("a search is a number, a commit or text", () => {
  assert.deepEqual(searchOf("#482"), { by: "number", number: 482 });
  assert.deepEqual(searchOf("app#482"), { by: "number", number: 482, repository: "app" });
  assert.deepEqual(searchOf("acme/app #482"), { by: "number", number: 482, repository: "acme/app" });
  const id = "run_019b4c7e-0001-7000-8000-000000007919";
  for (const said of [id, `https://ci.example.test/runs/${id}`, `http://localhost:3000/runs/${id}/jobs/job_1?attempt=att_1#24-31`]) assert.deepEqual(searchOf(said), { by: "run", id });
  assert.deepEqual(searchOf(`https://ci.example.test/runs/../${id.slice(0, 20)}`).by, "text");
  assert.deepEqual(searchOf("013C6EF"), { by: "sha", prefix: "013c6ef" });
  assert.deepEqual(searchOf("482"), { by: "text", text: "482" });
  assert.ok(isMatch(row({ pr: 482 }), "#482") && !isMatch(row({ pr: 4820 }), "#482"));
  assert.ok(isMatch(row({ number: 482 }), "App#482") && isMatch(row({ number: 482 }), "acme/app#482") && !isMatch(row({ number: 482 }), "web#482"));
  assert.deepEqual(byNumber([row({ id: "run_2", pr: 482 }), row({ id: "run_1", number: 482 })], "#482")?.map(({ title, runs }) => [title, runs[0]!.id]), [["Run #482", "run_1"], ["Pull request #482", "run_2"]]);
  assert.ok(isMatch(row(), "priya retry") && !isMatch(row(), "priya cache"));
});

test("a pipeline is asked for by its name, and looked for where the controller cannot", async () => {
  const list = asked({ runs: [] });
  await readRuns(list.read, { pipeline: "nightly" }, "acme");
  assert.deepEqual(list.paths, ["/api/v1/runs?limit=50&include=jobs%2Cfailure&pipeline=nightly&tenant=acme"]);
  const number = asked({ runs: [] }, { runs: [row({ pr: 12 }), row({ id: "run_2", pr: 12, pipeline: "nightly" })] });
  const found = await readRuns(number.read, { repository: "acme/app", q: "#12", pipeline: "nightly" }, null);
  assert.deepEqual(found.ok && found.value.runs.map(({ id }) => id), ["run_2"]);
});

test("a search goes to the list that knows it, and says when it only saw the newest runs", async () => {
  const number = asked({ runs: [row({ id: "run_2", number: 12 })] }, { runs: [row({ pr: 12 })] });
  const found = await readRuns(number.read, { repository: "acme/app", q: "#12" }, null);
  assert.deepEqual(number.paths, ["/api/v1/runs?limit=50&include=jobs%2Cfailure&number=12&repository=acme%2Fapp", "/api/v1/runs?limit=50&include=jobs%2Cfailure&pr=12&repository=acme%2Fapp"]);
  assert.deepEqual(found.ok && found.value.runs.map(({ id }) => id), ["run_2", "run_1"]);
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

test("a run that waits for a person says so, and rests once nothing else goes on", () => {
  const deploy = ["deploy", "blocked", null, null, null, null] as [string, "blocked", null, null, null, null];
  const waits = (state: "passed" | "running") => row({ state: "active", waits_for_approval: true, jobs: [["test", state, 0, 1, 2, null], deploy] });
  assert.equal(noteOf(waits("passed"), undefined), "Waits for approval");
  assert.deepEqual([restsOnApproval(waits("passed")), restsOnApproval(waits("running")), restsOnApproval(row({ state: "active", jobs: [deploy] }))], [true, false, false]);
});

test("a run says why it did not pass, and nothing it does not know", () => {
  assert.equal(noteOf(row(), undefined), null);
  assert.equal(noteOf(row({ state: "allowed_failure", failure: { job: { name: "lint" }, step: { id: "clippy", exit_code: 1 }, message: null, failed_jobs: 1 } as never }), undefined), "lint, clippy: exit code 1");
  assert.equal(noteOf(row({ state: "failed", jobs: [["lint", "passed", 0, 1, 2, 3], ["test", "failed", 0, 1, 2, 3]] }), undefined), "test failed");
  assert.equal(noteOf(row({ state: "allowed_failure", jobs: [["lint", "passed", 0, 1, 2, 3], ["next", "allowed_failure", 0, 1, 2, 3]] }), undefined), "next failed, which is allowed");
  assert.equal(noteOf(row({ state: "canceled", jobs: [["test", "canceled", 0, 1, 2, 3], ["build", "canceled", 0, null, null, 3]] }), undefined), "Stopped in test");
  assert.equal(noteOf(row({ state: "canceled", jobs: [["test", "canceled", 0, null, null, 3]] }), undefined), "Canceled before it began");
  assert.equal(noteOf(row({ state: "pending" }), "image: no worker is large enough"), "image: no worker is large enough");
});

test("every filter is asked of the controller, and only a number or a commit is looked through here", async () => {
  const { read, paths } = asked({ runs: [] }, { runs: [row({ id: "run_a" }), row({ id: "run_b", author: "Sam Ito" })] });
  await readRuns(read, { branch: "main", event: "push", author: "Priya Raman" }, "acme");
  const query = new URL(paths[0]!, "http://x").searchParams;
  assert.deepEqual(["branch", "event", "author", "tenant"].map((name) => query.get(name)), ["main", "push", "Priya Raman", "acme"]);
  const page = await readRuns(read, { repository: "acme/app", q: "#7", author: "Priya Raman", branch: "main" }, null);
  assert.ok(page.ok);
  assert.deepEqual(page.value.runs.map(({ id }) => id), ["run_a"]);
});
