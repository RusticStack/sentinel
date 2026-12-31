/**
 * Holds the types of `src/api` and the fake controller to what the real one answers. `fixtures/answers.json` has an
 * example of each answer, written and kept current by `crates/sentinel-api/tests/support/web_answers.rs`.
 */
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { type Answer, judge } from "../contract.ts";
import { FAILED, FAILED_ATTEMPT, LIVE_ATTEMPT, world } from "../fake/data.ts";
import { fakeController } from "../fake/controller.ts";
import answers from "../fixtures/answers.json" with { type: "json" };

/** The fake world's own for the names in the requests. */
const NAMES: Record<string, string> = {
  run: FAILED,
  told_run: FAILED,
  again: FAILED,
  attempt: FAILED_ATTEMPT,
  told: FAILED_ATTEMPT,
  offline: FAILED_ATTEMPT,
  live: LIVE_ATTEMPT,
  artifact: world().artifacts.get(FAILED)![0]!.id,
  repository: "app",
  repository_id: "repo_app",
  secret: "NPM_TOKEN",
  member: "usr_1",
};

/** What the fake shows and the example has no occasion for, with everything below it. The type says that it exists. */
const SELDOM = [
  "Me.csrf",
  "Run.actor",
  "Run.jobs[].outputs",
  "RunSnapshot.run.actor",
  "RunSnapshot.run.jobs[].outputs",
  "RunSnapshot.run.jobs[].started_by",
  "RunHistogram.buckets[]",
  "Queue.jobs[].reason",
  "Workers.pools[].workers[].draining_since_ms",
  "Durations.jobs[].phases.checkout_",
  "Durations.jobs[].phases.services",
  "Comparison.base",
  "Comparison.head",
  "Comparison.delta_ns",
  "Backups.scheduler",
  "Windows.images[].licence.edition",
  "Windows.images[].licence.channel",
  "Durations.jobs[].phases.checkout_fetch",
  "Durations.jobs[].phases.checkout_materialize",
];

const { server } = fakeController();
let origin = "";
let headers: Record<string, string> = {};
const fake: { request: string; answer: Answer }[] = [];

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/v1`;
  const login = await fetch(`${origin}/login`, { method: "POST", body: JSON.stringify({ username: "dana", password: "correct horse" }) });
  headers = { cookie: login.headers.get("set-cookie")!.split(";")[0]! };
  // The reader administers everything, and somebody was given a repository.
  const books = { admin: true, platform: true, set: { given: { app: [{ user: "usr_1", access: ["read", "run"] }] } } };
  await fetch(`${new URL(origin).origin}/__fake/office`, { method: "POST", body: JSON.stringify(books) });
  const { pools } = (await (await fetch(`${origin}/workers?tenant=acme`, { headers })).json()) as { pools: { workers: { id: string }[] }[] };
  NAMES.worker = pools[0]!.workers[0]!.id;
  for (const { module, type, request } of answers) {
    const response = await fetch(origin + request.replace(/\{(\w+)\}/g, (_, name: string) => NAMES[name]!), { headers });
    assert.equal(response.status, 200, `the fake controller has no answer to ${request}`);
    fake.push({ request, answer: [module, type, await response.json()] });
  }
});
after(() => server.close());

test("the types of src/api say what the controller answers", () => judge(answers.map(({ module, type, answer }) => [module, type, answer])));

test("the fake controller answers what the types say", () => judge(fake.map(({ answer }) => answer)));

/** Every field in a value by its path, and every object as its path and "{}". */
function fields(value: unknown, into: Set<string>, at = ""): Set<string> {
  if (Array.isArray(value)) for (const each of value) fields(each, into, `${at}[]`);
  else if (value && typeof value === "object") {
    into.add(`${at}{}`);
    for (const [name, each] of Object.entries(value)) {
      into.add(`${at}.${name}`);
      fields(each, into, `${at}.${name}`);
    }
  }
  return into;
}

test("the fake controller has no field that the controller lacks", () => {
  const real = new Map<string, Set<string>>();
  for (const { type, answer } of answers) real.set(type, fields(answer, real.get(type) ?? new Set()));
  const invented = fake.flatMap(({ answer: [, type, value] }) => {
    const known = real.get(type)!;
    // Below a null or an empty list of the example nothing can be said.
    return [...fields(value, new Set())]
      .filter((path) => !path.endsWith("{}") && !known.has(path) && known.has(`${path.slice(0, path.lastIndexOf("."))}{}`))
      .map((path) => type + path);
  });
  assert.deepEqual([...new Set(invented)].filter((path) => !SELDOM.some((each) => path.startsWith(each))), []);
});
