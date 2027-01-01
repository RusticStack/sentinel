import assert from "node:assert/strict";
import { test } from "node:test";
import type { Work } from "../../src/api/aggregate.ts";
import { firstOf, isSlower, type Need, needsOf, sentenceOf, unseenOf } from "../../src/features/overview/needs.ts";
import { insteadWords, standsWords } from "../../src/lib/states.ts";

let clock = 0;
const run = (id: string, state: string, branch: string, extra = {}) => ({
  id, state, pr: null, pipeline: "ci", sha: "0".repeat(40), trigger: "push", ref_name: `refs/heads/${branch}`, head_ref: branch, created_ms: ++clock, repository: { tenant: "acme", name: "app" }, ...extra,
});
const page = (...runs: object[]) => ({ ok: true, value: { runs, next: null } });
const work = (parts: object) => parts as unknown as Work;
const repository = (id: string, extra: object) => ({ id, repository: { tenant: "acme", name: "app" }, branch: "main", state: "passed", instead: null, by: null, usual_ms: null, change_ms: null, ...extra });
const kinds = (needs: Need[]) => needs.map(({ kind }) => kind);

test("of my branches only the newest run counts, and none while another goes on", () => {
  assert.deepEqual(kinds(needsOf(work({ mine: page(run("a", "failed", "x"), run("b", "passed", "x")) }))), []);
  assert.deepEqual(kinds(needsOf(work({ mine: page(run("a", "passed", "x"), run("b", "failed", "x")) }))), ["failed"]);
  assert.deepEqual(kinds(needsOf(work({ mine: page(run("a", "failed", "x")), active: page(run("b", "running", "x")) }))), []);
});

test("a main branch that is red is listed once, also when its run is not in hand", () => {
  const red = run("a", "failed", "main");
  const repositories = { ok: true, value: { repositories: [repository("r", { state: "failed", by: { run: "a", trigger: "push" } })], total: 1 } };
  const both = needsOf(work({ mine: page(red), failed: [page(red)], repositories }));
  assert.deepEqual(both.map(({ key }) => key), ["a"]);
  assert.deepEqual(needsOf(work({ repositories })).map((need) => need.kind === "failed" && need.run), [null]);
});

test("a repository without a known default branch is told of the branch that fails, and of no pass", () => {
  const beside = run("b", "failed", "beside");
  const unnamed = (state: string | null, instead: object, by = "b") => needsOf(work({ failed: [page(beside)], repositories: { ok: true, value: { repositories: [repository("r", { branch: null, state, instead, by: { run: by, trigger: "push" } })], total: 1 } } }));
  const [need] = unnamed("failed", { branch: "trunk", state: "failed" }, "t");
  assert.deepEqual(need && need.kind === "failed" && [need.run, need.branch], [null, "trunk"]);
  assert.deepEqual(unnamed("failed", { branch: "beside", state: "failed" }).map(({ key }) => key), ["b"]);
  assert.deepEqual(unnamed(null, { branch: "beside", state: "passed" }), []);
  assert.equal(insteadWords({ branch: "trunk", state: "failed" }, { trigger: "push" }), "failed on trunk");
  assert.equal(insteadWords({ branch: "beside", state: "passed" }, null), "newest run passed on beside");
  assert.equal(insteadWords({ branch: "trunk", state: "failed" }, { trigger: "schedule" }), "the scheduled run failed on trunk");
  assert.equal(insteadWords({ branch: "trunk", state: "passed" }, { trigger: "manual" }), "newest run passed on trunk, started by hand");
});

test("a red main branch leads to the run that decides, not to the newest that failed there", () => {
  const byHand = run("m", "failed", "main", { trigger: "manual" });
  const nightly = run("n", "failed", "main", { trigger: "schedule" });
  const of = (failed: object[], trigger: string) => needsOf(work({ failed: [page(...failed)], repositories: { ok: true, value: { repositories: [repository("r", { state: "failed", by: { run: "n", trigger } })], total: 1 } } }));
  assert.deepEqual(of([byHand, nightly], "schedule").map(({ key }) => key), ["n"]);
  assert.deepEqual(of([byHand], "schedule").map((need) => need.kind === "failed" && [need.run, need.by]), [[null, { run: "n", trigger: "schedule" }]]);
  assert.equal(standsWords("failed", { trigger: "schedule" }), ": the scheduled run failed");
  assert.equal(standsWords("passed", { trigger: "manual" }), ", started by hand");
  assert.equal(standsWords("failed", { trigger: "push" }), "");
});

test("the sentence counts every branch that is red, also those whose rows are not in hand", () => {
  const red = ["a", "b"].map((id) => repository(id, { state: "failed", repository: { tenant: "acme", name: id } }));
  const of = work({ repositories: { ok: true, value: { repositories: red, total: 90, next: null, standing: { failing: 30, not_failing: 60, unnamed: 0, none: 0, unread: 0 } } } });
  assert.equal(unseenOf(of), 28);
  assert.equal(sentenceOf(needsOf(of), null, false, unseenOf(of)), "30 runs failed");
});

test("jobs that waiting will not start are one entry for their run", () => {
  const job = (name: string, code: string) => ({ job: name, name, run: "r", repo: "x", age_ms: 5, reason: { code } });
  const needs = needsOf(work({ queue: [{ organization: "acme", ok: true, value: { jobs: [job("a", "label_missing"), job("b", "arch_mismatch"), job("c", "capacity")], total: 3 } }] }));
  assert.deepEqual(needs.map((need) => need.kind === "stuck" && need.jobs.length), [2]);
  assert.equal(sentenceOf(needs, null, false), "Two jobs have nowhere to run");
});

test("what waits for the reader's approval comes first and is named by itself", () => {
  const asks = { job: { id: "j", name: "deploy" }, run: { id: "r", number: 7 }, repository: { tenant: "acme", name: "app" }, ask: "Deploy?", asked_ms: 1, expires_ms: 2 };
  const needs = needsOf(work({ approvals: { ok: true, value: { approvals: [asks] } }, mine: page(run("b", "failed", "x")) }));
  assert.deepEqual(kinds(needs), ["approval", "failed"]);
  assert.equal(sentenceOf(needs, null, false), "One job waits for your approval, one run failed");
});

test("a push that started no run is something to look at", () => {
  const came = { event: "push", ref: "refs/heads/main", subject: "Try it", reason: "image_unresolved", detail: "jobs.test.image: no such tag", received_ms: 1, next_attempt_ms: null };
  const needs = needsOf(work({ repositories: { ok: true, value: { repositories: [repository("r", { unstarted: came }), repository("s", { unstarted: null })], total: 2 } } }));
  assert.deepEqual(kinds(needs), ["unstarted"]);
  assert.equal(sentenceOf(needs, null, false), "One push started no run");
  // One that is tried again may still start its run.
  const waits = needsOf(work({ repositories: { ok: true, value: { repositories: [repository("r", { unstarted: { ...came, next_attempt_ms: 2 } })], total: 1 } } }));
  assert.equal(sentenceOf(waits, null, false), "One push waits to be tried again");
  assert.equal(sentenceOf([...needs, ...waits], null, false), "One push started no run, one push waits to be tried again");
});

test("the sentence never says that all is well when something was not read", () => {
  assert.equal(sentenceOf([], { count: 0, more: false }, false), "Nothing needs you");
  assert.equal(sentenceOf([], { count: 2, more: false }, false), "Nothing needs you, two runs are in progress");
  assert.equal(sentenceOf([], null, true), "Not everything could be read");
});

test("a release to install, and one that did not come up, are told of", () => {
  const needs = (newer: string, failed: string) => needsOf(work({ updates: { ok: true, value: { newer, able: true, failed } } })).map((need) => need.kind === "release" && [need.version, need.failed]);
  assert.deepEqual(needs("", ""), []);
  assert.deepEqual(needs("2.0.0", ""), [["2.0.0", false]]);
  assert.deepEqual(needs("", "2.0.0"), [["2.0.0", true]]);
});

test("a few red branches do not hide the other kinds", () => {
  const need = (kind: string, key: string) => ({ kind, key }) as unknown as Need;
  const needs = [...["a", "b", "c", "d", "e", "f"].map((key) => need("failed", key)), need("stuck", "s"), need("storage", "t")];
  assert.deepEqual(firstOf(needs, 5).map(({ key }) => key), ["a", "b", "c", "s", "t"]);
});

test("slower is said only of a difference that is one", () => {
  const of = (usual_ms: number | null, change_ms: number | null) => isSlower(repository("r", { usual_ms, change_ms }) as unknown as Parameters<typeof isSlower>[0]);
  assert.equal(of(200_000, 80_000), true);
  assert.equal(of(200_000, 500), false);
  assert.equal(of(100_000, -80_000), false);
  assert.equal(of(200_000, null), false);
});
