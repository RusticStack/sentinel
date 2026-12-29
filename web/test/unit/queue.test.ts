import assert from "node:assert/strict";
import { test } from "node:test";
import type { WaitReason } from "../../src/api/work.ts";
import type { Work } from "../../src/api/aggregate.ts";
import { fitOf, fitsOf, kindOf } from "../../src/features/queue/fits.ts";
import { reasonsOf } from "../../src/features/queue/same-reason.ts";
import { sentenceOf, waitingOf, wordsOf } from "../../src/features/queue/waiting.ts";

const waits = (run: string, age_ms: number, reason: Omit<WaitReason, "text">) => ({ job: "job_1", name: "test", run, repo: "repo_1", age_ms, reason: { ...reason, text: reason.code } });
const queue = (...jobs: ReturnType<typeof waits>[]): Work => ({ queue: [{ organization: "acme", ok: true, value: { jobs, total: jobs.length, placement_paused: null } }] }) as unknown as Work;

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
const worker = (whole: ReturnType<typeof size> | undefined, free = whole ?? size(0, 0), extra = {}) => ({ id: "wrk_1", connected: true, draining: false, capacity: whole, free, held: whole && { cpu_millis: whole.cpu_millis - free.cpu_millis, memory_bytes: whole.memory_bytes - free.memory_bytes }, ...extra }) as unknown as Parameters<typeof fitsOf>[0][number];

test("a worker fits, is busy, is too small, or cannot take work", () => {
  assert.deepEqual(fitOf(worker(size(8, 16)), size(8, 16), true), { is: "fits", text: "Has room" });
  assert.deepEqual(fitOf(worker(size(8, 16), size(2, 16)), size(4, 4), true), { is: "busy", text: "Busy, 2 cores short now" });
  assert.deepEqual(fitOf(worker(size(8, 16)), size(12, 24), true), { is: "small", text: "4 cores and 8.0 GiB of memory short" });
  assert.deepEqual(fitOf(worker(size(8, 16, 10)), size(1, 1, 30), true), { is: "small", text: "20 GiB of disk short" });
  assert.equal(fitOf(worker(size(8, 16), undefined, { draining: true }), size(1, 1), true).text, "Draining");
  assert.equal(fitOf(worker(size(8, 16), undefined, { connected: false }), size(1, 1), true).text, "Offline");
  assert.equal(fitOf(worker(size(8, 16), undefined, { held_off_until_ms: 1 }), size(1, 1), true).text, "Held off, lost jobs");
  // How much others use of it is not said to everybody.
  assert.deepEqual(fitOf(worker(size(8, 16)), size(4, 4), false), { is: "fits", text: "Large enough" });
  assert.deepEqual(fitOf(worker(size(8, 16), size(2, 16)), size(4, 4), false), { is: "busy", text: "Your jobs use it, 2 cores short now" });
  // A size that was not reported is not a size of nothing.
  assert.equal(fitOf(worker(undefined), size(1, 1), true).text, "Its size is not known yet");
});

test("the workers that would do come first, and of the small ones the closest", () => {
  const [near, far, busy, free] = [worker(size(30, 64)), worker(size(4, 8)), worker(size(64, 64), size(0, 0)), worker(size(64, 64))];
  assert.deepEqual(fitsOf([far, near, busy, free], size(32, 32), { code: "capacity", text: "" }, true).map((each) => each.worker), [free, busy, near, far]);
});

test("workers are compared by what they lack, the nearest first", () => {
  const reason: WaitReason = { code: "label_missing", text: "", arch: "aarch64", labels: ["gpu", "ssd"], nowhere: ["gpu"] };
  const named = (name: string, arch: string, labels: string[], extra = {}) => worker(size(8, 16), undefined, { name, arch, labels, ...extra });
  const found = fitsOf([named("far", "x86_64", []), named("away", "aarch64", ["ssd"], { connected: false }), named("near", "aarch64", ["ssd"]), named("half", "x86_64", ["ssd"])], size(4, 4), reason, true);
  assert.deepEqual(found.map(({ worker: { name }, fit }) => [name, fit.text]), [["near", "Lacks gpu"], ["half", "Lacks arm64 and gpu"], ["far", "Lacks arm64, gpu and ssd"], ["away", "Offline"]]);
  const closest = { ...reason, closest: { id: "wrk_2", name: "second" } };
  assert.equal(fitsOf([named("first", "aarch64", ["ssd"]), named("second", "aarch64", ["ssd"], { id: "wrk_2" })], size(4, 4), closest, true)[0]!.worker.name, "second");
  assert.deepEqual(kindOf(reason), ["arm64", "the labels gpu and ssd"]);
  assert.equal(fitsOf([named("small", "aarch64", ["ssd"])], size(12, 4), reason, true)[0]!.fit.text, "Lacks gpu, 4 cores short");
  const runtime: WaitReason = { code: "runtime_missing", text: "", os: "linux", isolation: "microvm", have: [] };
  assert.equal(fitsOf([named("any", "x86_64", [])], size(1, 1), runtime, true)[0]!.fit.text, "Lacks Linux in a microVM");
  assert.equal(fitsOf([named("any", "x86_64", [])], size(1, 1), { ...runtime, docker: true }, true)[0]!.fit.text, "Lacks a Docker engine");
});

test("jobs that wait for the same are named together", () => {
  const [run] = waitingOf(queue(waits("a", 1, { code: "capacity" }), { ...waits("a", 1, { code: "capacity" }), name: "build" }, waits("a", 1, { code: "label_missing" })));
  assert.deepEqual(reasonsOf(run!.jobs).map(({ reason: { code }, stuck, names }) => [code, stuck, names]), [["label_missing", true, ["test"]], ["capacity", false, ["test", "build"]]]);
});

test("jobs that a fault ended are together only when it was the same", () => {
  const again = (name: string, failure_class: string, message?: string) => ({ ...waits("run", 1, { code: "runs_again" }), name, stuck: false, fault: { failure_class, failure: message ? { message } : null } });
  const jobs = [again("a", "worker_lost"), again("b", "preparation", "image pull: registry.example sent nothing for 30 s"), again("c", "worker_lost")];
  assert.deepEqual(
    reasonsOf(jobs as unknown as Parameters<typeof reasonsOf>[0]).map(({ names, fault }) => [names, fault]),
    [[["a", "c"], "The worker was lost while the job ran."], [["b"], "The worker could not get the image from the registry."]],
  );
});

test("the workers that a reason names are cut out of it, and nothing that only looks like them", () => {
  const near = { code: "label_missing", text: "no worker has the label arm; the closest, arm, lacks arm-big", closest: { id: "wrk_1", name: "arm" } };
  assert.deepEqual(wordsOf(near), [{ text: "no worker has the label arm; the closest, " }, { text: "arm", worker: "wrk_1" }, { text: ", lacks arm-big" }]);
  const away = { code: "worker_offline", text: "the workers that could run it are offline: arm-1, arm-10", workers: [{ id: "wrk_10", name: "arm-10" }, { id: "wrk_1", name: "arm-1" }] };
  assert.deepEqual(wordsOf(away).map(({ worker }) => worker), [undefined, "wrk_1", undefined, "wrk_10"]);
  assert.deepEqual(wordsOf({ code: "capacity", text: "the workers that could run it are busy" }), [{ text: "the workers that could run it are busy" }]);
  const unnamed = { code: "label_missing", text: "no worker has the label gpu", closest: { id: "wrk_1", name: "build-1" } };
  assert.deepEqual(wordsOf(unnamed), [{ text: "no worker has the label gpu" }, { text: "; the closest is " }, { text: "build-1", worker: "wrk_1" }]);
  assert.deepEqual(wordsOf({ code: "drain", text: "all are draining", workers: [{ id: "wrk_1", name: "" }] }), [{ text: "all are draining" }]);
});
