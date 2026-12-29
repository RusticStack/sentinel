import assert from "node:assert/strict";
import { afterEach, beforeEach, mock, test } from "node:test";
import { changes, type Link, logChunks, Refused, retryDelay, runChanges } from "../../src/api/live.ts";

const fault = (retry_after_ms?: number) => ({ status: 429, code: "rate_limited", message: "", retry_after_ms });

test("a wait the controller names is kept and only spread out", () => {
  for (const failures of [0, 5, 50]) {
    assert.equal(retryDelay(fault(1000), failures, 0), 800);
    assert.equal(retryDelay(fault(1000), failures, 1), 1200);
  }
  assert.equal(retryDelay(fault(1), 0, 0.5), 250);
  assert.equal(retryDelay(fault(600_000), 0, 0.5), 15_000);
});

test("without one, waits grow to a bound", () => {
  assert.equal(retryDelay(fault(), 0, 0.5), 500);
  assert.equal(retryDelay(fault(), 3, 0.5), 4000);
  assert.equal(retryDelay(fault(), 99, 0.5), 15_000);
});

/* Streams, over a `fetch` that answers from a script: one entry for each connection. */

type Answer = string[] | { status: number; body?: object } | "unreachable" | "silent";
let script: Answer[] = [];
let asked: { path: string; from: string }[] = [];
let links: Link[] = [];
const tab = Object.assign(new EventTarget(), { visibilityState: "visible" });
const options = () => ({ signal: AbortSignal.timeout(20_000), onLink: (link: Link) => void links.push(link) });

beforeEach(() => {
  [script, asked, links] = [[], [], []];
  tab.visibilityState = "visible";
  Object.assign(globalThis, { document: tab });
  // The waits themselves are `retryDelay`'s matter.
  mock.method(Math, "random", () => 0);
  mock.method(globalThis, "fetch", async (path: string, { headers, signal }: { headers: Record<string, string>; signal: AbortSignal }) => {
    asked.push({ path, from: headers["last-event-id"]! });
    const answer = script.shift() ?? "unreachable";
    if (answer === "unreachable") throw new TypeError("fetch failed");
    if (answer !== "silent" && !Array.isArray(answer)) return Response.json(answer.body ?? {}, { status: answer.status });
    const pieces = answer === "silent" ? [] : answer.map((piece) => new TextEncoder().encode(piece));
    return new Response(
      new ReadableStream({
        start: (controller) => signal.addEventListener("abort", () => controller.error(signal.reason)),
        pull(controller) {
          const piece = pieces.shift();
          if (piece) controller.enqueue(piece);
          else if (answer !== "silent") controller.close();
        },
      }),
    );
  });
});
afterEach(() => mock.restoreAll());

const event = (name: string, data: unknown, id?: string) => `event: ${name}\n${id ? `id: ${id}\n` : ""}data: ${JSON.stringify(data)}\n\n`;
const live = event("status", { state: "live" });
const state = (version: string, name = "run") => event(name, { version, finished: name === "finished", run: {} }, version);
const frames = (from: number, to: number) =>
  event("frames", { first_line: from, frames: Array.from({ length: to - from + 1 }, (_, i) => ({ seq: from + i, step: 0, stream: "stdout", text: "ü\n" })), gaps: [] }, String(to));
const all = async <T>(values: AsyncIterable<T>) => {
  const found: T[] = [];
  for await (const value of values) found.push(value);
  return found;
};

test("events arrive whole however the network cuts them", async () => {
  const bytes = `${live}:\n\n${frames(1, 2)}${frames(3, 3)}${event("complete", { attempt: "att_1", gaps: [] })}`;
  for (const size of [1, 7, 4096]) {
    script = [bytes.match(new RegExp(`[^]{1,${size}}`, "g"))!];
    const chunks = await all(logChunks("att_1", 0, options()));
    assert.deepEqual(chunks.map(({ first_line, frames, complete }) => [first_line, frames.length, complete]), [[1, 2, false], [3, 1, false], [null, 0, true]]);
    assert.equal(chunks[0]!.frames[0]!.text, "ü\n");
  }
});

test("a cut stream goes on from the last event, and one cut is not worth a word", async () => {
  script = [[live, frames(1, 2)], [live, frames(3, 3), event("complete", { attempt: "att_1", gaps: [[4, 5]] })]];
  const chunks = await all(logChunks("att_1", 0, options()));
  assert.deepEqual(asked.map(({ from }) => from), ["0", "2"]);
  assert.deepEqual(chunks.flatMap(({ frames }) => frames.map(({ seq }) => seq)), [1, 2, 3]);
  assert.deepEqual(chunks.at(-1)!.gaps, [[4, 5]]);
  assert.deepEqual(links, ["live", "live"]);
});

test("an outage and a full controller are told apart, and both end", async () => {
  script = ["unreachable", { status: 429, body: { code: "rate_limited", message: "busy", details: { retry_after_ms: 1 } } }, { status: 502 }, [live, state("b", "finished")]];
  const changes = await all(runChanges("run_1", "a", options()));
  assert.deepEqual(links, ["offline", "busy", "offline", "live"]);
  assert.deepEqual(changes.map(({ version, finished }) => [version, finished]), [["b", true]]);
  assert.ok(asked.every(({ path, from }) => path === "/api/v1/runs/run_1/events" && from === "a"));
});

test("a controller that stops is come back to", async () => {
  script = [[live, state("b"), event("status", { state: "stopping" }), state("never read")], [live, state("c", "finished")]];
  const changes = await all(runChanges("run_1", "a", options()));
  assert.deepEqual(changes.map(({ version }) => version), ["b", "c"]);
  assert.deepEqual(asked.map(({ from }) => from), ["a", "b"]);
});

test("a refusal ends it, before the stream opens or while it runs", async () => {
  for (const [answer, status] of [
    [{ status: 404, body: { code: "not_found", message: "not found" } }, 404],
    [[live, event("refused", { code: "unauthenticated", message: "sign in again" })], 401],
    [[live, event("refused", { code: "forbidden", message: "no" })], 403],
  ] as [Answer, number][]) {
    script = [answer];
    await assert.rejects(all(runChanges("run_1", "a", options())), (error) => error instanceof Refused && error.fault.status === status);
    assert.equal(script.length, 0);
  }
  assert.equal(asked.length, 3);
});

test("the caller's end is the connection's end", async () => {
  script = ["silent"];
  const stop = new AbortController();
  const waiting = all(runChanges("run_1", "a", { signal: stop.signal }));
  setTimeout(() => stop.abort(), 20);
  await assert.rejects(waiting, { name: "AbortError" });
  assert.equal(asked.length, 1);
});

test("a log is not read for a hidden tab, and goes on when it is seen", async () => {
  tab.visibilityState = "hidden";
  script = [[live, frames(1, 1), event("complete", { attempt: "att_1", gaps: [] })]];
  const reading = all(logChunks("att_1", 0, options()));
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(asked.length, 0);
  tab.visibilityState = "visible";
  tab.dispatchEvent(new Event("visibilitychange"));
  assert.equal((await reading).length, 2);
});

test("a hidden tab holds no connection, for a run either, and goes on where it was", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  const settle = async () => {
    for (let i = 0; i < 20; i++) await new Promise(setImmediate);
  };
  const show = (state: string) => {
    tab.visibilityState = state;
    tab.dispatchEvent(new Event("visibilitychange"));
  };
  try {
    script = ["silent", [live, state("b", "finished")]];
    const reading = all(runChanges("run_1", "a", options()));
    await settle();
    show("hidden");
    mock.timers.tick(5_000);
    await settle();
    mock.timers.tick(60_000);
    await settle();
    assert.equal(asked.length, 1);
    show("visible");
    await settle();
    assert.equal((await reading).length, 1);
    assert.equal(asked.length, 2);
  } finally {
    show("visible");
    mock.timers.reset();
  }
});

test("a connection without a sign of life is given up", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    script = ["silent", [live, state("b", "finished")]];
    const reading = all(runChanges("run_1", "a", { signal: new AbortController().signal }));
    const settle = async () => {
      for (let i = 0; i < 20; i++) await new Promise(setImmediate);
    };
    await settle();
    mock.timers.tick(39_000);
    await settle();
    assert.equal(asked.length, 1);
    mock.timers.tick(1_000);
    await settle();
    mock.timers.tick(1_000);
    await settle();
    assert.equal((await reading)[0]!.version, "b");
  } finally {
    mock.timers.reset();
  }
});

/* The tabs of one browser: Node has its channels, and the locks are these. */

function lockOneAtATime() {
  const waiting: (() => void)[] = [];
  let held = false;
  const request = async (_: string, { signal }: { signal: AbortSignal }, work: () => Promise<void>) => {
    if (held)
      await new Promise<void>((resolve, reject) => {
        waiting.push(resolve);
        signal.addEventListener("abort", () => {
          waiting.splice(waiting.indexOf(resolve) >>> 0, 1);
          reject(signal.reason);
        });
      });
    held = true;
    try {
      await work();
    } finally {
      held = false;
      waiting.shift()?.();
    }
  };
  Object.defineProperty(globalThis, "navigator", { value: { locks: { request } }, configurable: true });
}

const changed = (id: string, ...of: string[]) => event("changed", { of }, id);
const told = async (tab: AsyncGenerator<string[]>) => (await tab.next()).value;

test("the tabs of a browser share one connection, and the next one goes on where the last one stopped", async () => {
  lockOneAtATime();
  const [first, second] = [new AbortController(), new AbortController()];
  let send = (_: string) => {};
  mock.method(globalThis, "fetch", async (path: string, { headers, signal }: { headers: Record<string, string>; signal: AbortSignal }) => {
    asked.push({ path, from: headers["last-event-id"]! });
    return new Response(
      new ReadableStream({
        start(controller) {
          send = (text) => controller.enqueue(new TextEncoder().encode(text));
          signal.addEventListener("abort", () => controller.error(signal.reason));
          send(live);
        },
      }),
    );
  });
  const open = (from: string, { signal }: AbortController) => changes("usr_1", "acme", from, { signal, onLink: (link) => void links.push(link) });
  const one = open("p0", first);
  const heard = told(one);
  await new Promise((resolve) => setTimeout(resolve, 20));
  send(changed("p1", "runs"));
  assert.deepEqual(await heard, ["runs"]);

  // It was read before the other tab's last event, so what lies between is read again.
  const two = open("p0", second);
  assert.deepEqual(await told(two), ["runs", "queue", "workers", "repositories"]);
  const both = [told(one), told(two)];
  send(changed("p2", "queue"));
  assert.deepEqual(await Promise.all(both), [["queue"], ["queue"]]);
  assert.deepEqual(asked, [{ path: "/api/v1/events?tenant=acme", from: "p0" }]);
  assert.deepEqual(links, ["live", "live"]);

  const next = told(two);
  const ended = assert.rejects(told(one));
  first.abort();
  await ended;
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(asked.at(-1)!.from, "p2");
  send(changed("p3", "workers"));
  assert.deepEqual(await next, ["workers"]);
  const over = assert.rejects(told(two));
  second.abort();
  await over;
});
