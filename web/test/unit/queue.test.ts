import assert from "node:assert/strict";
import { test } from "node:test";
import type { WaitReason } from "../../src/api/work.ts";
import type { Work } from "../../src/api/aggregate.ts";
import { reasonOf } from "../../src/features/queue/reasons.ts";
import { fitOf, fitsOf, sentenceOf, waitingOf } from "../../src/features/queue/waiting.ts";

const waits = (run: string, age_ms: number, reason: WaitReason) => ({ job: "job_1", name: "test", run, repo: "repo_1", age_ms, reason });
const queue = (...jobs: ReturnType<typeof waits>[]): Work => ({ queue: [{ organization: "acme", ok: true, value: { jobs, total: jobs.length, placement_paused: null } }] }) as unknown as Work;

test("a reason says what is short, and whether waiting will help", () => {
  assert.deepEqual(reasonOf({ code: "no_matching_worker", cpu_short: 2000, memory_short: 2 ** 30 }), { text: "no worker is large enough, the closest is 2 cores and 1.0 GiB of memory short", stuck: true });
  assert.deepEqual(reasonOf({ code: "no_matching_worker", cpu_short: 0, memory_short: 0 }).text, "no worker is large enough");
  assert.deepEqual(reasonOf({ code: "runtime_missing", os: "linux", isolation: "microvm" }).text, "no worker offers Linux in a microVM");
  assert.deepEqual(reasonOf({ code: "runtime_missing", os: "windows", isolation: null }).text, "no worker offers Windows");
  assert.equal(reasonOf({ code: "capacity" }).stuck, false);
});

test("a reason this version does not know is shown by its name", () => {
  assert.deepEqual(reasonOf({ code: "moon_phase" }), { text: "moon phase", stuck: false });
});

test("runs that waiting will not start come first, then the oldest, each with its most telling job on top", () => {
  const waiting = waitingOf(
    queue(waits("run_new", 10, { code: "capacity" }), waits("run_old", 50, { code: "capacity" }), waits("run_stuck", 5, { code: "dependency" }), waits("run_stuck", 5, { code: "capacity" }), waits("run_stuck", 4, { code: "label_missing" })),
  );
  assert.deepEqual(waiting.map(({ run, age_ms, stuck }) => [run, age_ms, stuck]), [["run_stuck", 5, true], ["run_old", 50, false], ["run_new", 10, false]]);
  assert.deepEqual(waiting[0]!.jobs.map(({ reason }) => reason.code), ["label_missing", "capacity", "dependency"]);
  assert.equal(waiting[0]!.known, null);
});

test("the queue in one sentence counts what is not listed too", () => {
  assert.equal(sentenceOf(0, []), "Nothing waits");
  assert.equal(sentenceOf(1, waitingOf(queue(waits("a", 1, { code: "capacity" })))), "One job waits");
  assert.equal(sentenceOf(340, waitingOf(queue(waits("a", 1, { code: "worker_offline" })))), "340 jobs wait, at least one needs somebody");
  assert.equal(sentenceOf(1, waitingOf(queue(waits("a", 1, { code: "capacity" }))), true), "At least one job waits");
});

const GIB = 2 ** 30;
const size = (cpu: number, memory: number, disk = 100) => ({ cpu_millis: cpu * 1000, memory_bytes: memory * GIB, disk_bytes: disk * GIB });
const worker = (whole: ReturnType<typeof size> | undefined, free = whole ?? size(0, 0), extra = {}) => ({ id: "wrk_1", connected: true, draining: false, capacity: whole, free, ...extra }) as unknown as Parameters<typeof fitsOf>[0][number];

test("a worker fits, is busy, is too small, or cannot take work", () => {
  assert.deepEqual(fitOf(worker(size(8, 16)), size(8, 16)), { is: "fits", text: "Has room" });
  assert.deepEqual(fitOf(worker(size(8, 16), size(2, 16)), size(4, 4)), { is: "busy", text: "Busy, 2 cores short now" });
  assert.deepEqual(fitOf(worker(size(8, 16)), size(12, 24)), { is: "small", text: "4 cores and 8.0 GiB of memory short" });
  assert.deepEqual(fitOf(worker(size(8, 16, 10)), size(1, 1, 30)), { is: "small", text: "20 GiB of disk short" });
  assert.equal(fitOf(worker(size(8, 16), undefined, { draining: true }), size(1, 1)).text, "Draining");
  assert.equal(fitOf(worker(size(8, 16), undefined, { connected: false }), size(1, 1)).text, "Offline");
  // A size that was not reported is not a size of nothing.
  assert.equal(fitOf(worker(undefined), size(1, 1)).text, "Its size is not known yet");
});

test("the workers that would do come first, and of the small ones the closest", () => {
  const [near, far, busy, free] = [worker(size(30, 64)), worker(size(4, 8)), worker(size(64, 64), size(0, 0)), worker(size(64, 64))];
  assert.deepEqual(fitsOf([far, near, busy, free], size(32, 32)).map((each) => each.worker), [free, busy, near, far]);
});
