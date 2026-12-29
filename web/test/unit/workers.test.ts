import assert from "node:assert/strict";
import { test } from "node:test";
import { loadOf, merge, standingOf } from "../../src/features/workers/machines.ts";
import { policyTexts, readPolicy } from "../../src/features/workers/policy.ts";
import { GIB } from "../../src/lib/amounts.ts";
import { office } from "../fake/office.ts";

const { workers, hosts, pools } = office();
const seenBy = (...names: string[]) => ({ pools: pools.filter(({ name }) => names.includes(name)).map((pool) => ({ ...pool, workers: workers.filter((worker) => worker.pool === pool.id) })) });

test("a worker that two organizations share is one machine", () => {
  const machines = merge([seenBy("default", "acme-arm"), seenBy("default")], null, null);
  assert.deepEqual(machines.map(({ name }) => name), ["arm-1", "build-1", "build-2"]);
  assert.deepEqual(machines.map(standingOf), ["offline", "ready", "draining"]);
});

test("each organization's own jobs on a worker are added up, and a platform administrator's answers are whole already", () => {
  const answer = (cores: number, jobs: number, of: number, pool: { kind?: "shared"; share?: true } = {}) => ({
    pools: [{ id: "pool_1", name: "default", ...pool, workers: [{ ...workers[0]!, held_attempts: jobs, held: { cpu_millis: cores * 1000, memory_bytes: cores * GIB }, capacity: { cpu_millis: of * 1000, memory_bytes: of * GIB } }] }],
  });
  const [own] = merge([answer(3, 1, 16), answer(5, 2, 16)], null, null);
  assert.deepEqual([own!.work!.held_attempts, loadOf(own!).cpu, loadOf(own!).memory], [3, [8000, 16_000], [8 * GIB, 16 * GIB]]);
  assert.equal(own!.work!.free, undefined);
  // Two shares are two parts of the machine, and neither answer has more than its own.
  const [parts] = merge([answer(4, 1, 8, { share: true }), answer(1, 1, 4, { share: true })], null, null);
  assert.deepEqual([loadOf(parts!).cpu, loadOf(parts!).memory], [[5000, 12_000], [5 * GIB, 12 * GIB]]);
  const [whole] = merge([answer(12, 3, 16, { kind: "shared" }), answer(12, 3, 16, { kind: "shared" })], null, null);
  assert.deepEqual([whole!.work!.held_attempts, loadOf(whole!).cpu], [3, [12_000, 16_000]]);
});

test("the platform sees every machine, and says so where it cannot see the work", () => {
  const machines = merge([seenBy("default")], { workers: hosts, upgrade_command: "" }, { pools });
  const spare = machines.find(({ name }) => name === "spare-1")!;
  assert.equal(spare.pool, "spare");
  assert.equal(spare.work, null);
  assert.deepEqual(loadOf(spare).cpu, [0, 32_000]);
});

test("a machine whose runtime is broken is not ready", () => {
  const [machine] = merge([], { workers: [{ ...hosts[0]!, ready: false }], upgrade_command: "" }, { pools });
  assert.equal(standingOf(machine!), "unfit");
});

test("what a worker has not reported is not shown as zero", () => {
  const { capacity: _, ...silent } = workers[0]!;
  const [machine] = merge([{ pools: [{ ...pools[0]!, workers: [silent] }] }], null, null);
  assert.deepEqual(loadOf(machine!), { cpu: null, memory: null, disk: null });
});

test("limits: empty is none, an untouched one is not rounded, a wrong one is refused", () => {
  const current = { cpu_millis: 1234, memory_bytes: 3 * GIB + 7, disk_bytes: null, priority: 5 };
  assert.deepEqual(readPolicy(policyTexts(current), current), { policy: current, problems: {} });
  assert.equal(readPolicy({ ...policyTexts(current), cpu: "" }, current).policy.cpu_millis, null);
  assert.deepEqual(Object.keys(readPolicy({ cpu: "0", memory: "x", disk: "", priority: "101" }, null).problems), ["cpu", "memory", "priority"]);
});
