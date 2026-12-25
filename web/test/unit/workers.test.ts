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
