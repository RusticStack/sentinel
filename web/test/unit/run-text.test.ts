import assert from "node:assert/strict";
import { test } from "node:test";
import { loaded } from "../../src/api/loaded.ts";
import type { Job, Run } from "../../src/api/types.ts";
import { type Read, runText } from "../../src/features/logs/run-text.ts";

const job = (name: string, state: string, attempt: string | null) => ({ name, state, attempt, terminal: true, attempt_number: attempt === "att_t" ? 2 : 1, timestamps: { leased_ms: 0, terminal_ms: 65_000 } }) as Job;
const run = (jobs: Job[]) => ({ repository: { tenant: "acme", name: "app" }, number: 7, state: "failed", subject: "Fix\nit", ref: "refs/heads/main", pr: null, sha: "abc", jobs }) as unknown as Run;
const page = (frames: [step: number, text: string][], next_after: number | null = null) => ({ frames: frames.map(([step, text], i) => ({ seq: i + 1, step, stream: "stdout", text })), next_after, complete: true, gaps: [] });
const NONE = { present: false };

const reading = (answers: Record<string, unknown>): Read => async <T>(path: string) => {
  const answer = answers[path.replace("/api/v1/attempts/", "").replace("&limit=500", "")];
  return answer === undefined ? { ok: false as const, error: { status: 404, code: "not_found", message: "not found" } } : loaded(answer as T);
};
async function all(text: AsyncGenerator<string>): Promise<string> {
  let out = "";
  for await (const part of text) out += part;
  return out;
}

test("the jobs that failed come first, each step has a head, and lines are what a terminal shows", async () => {
  const read = reading({
    "att_l/steps": NONE,
    "att_l/logs?after=0": page([[0, "fine"]]),
    "att_t/steps": { present: true, steps: [{ index: 0, id: "prepare", outcome: "passed" }, { index: 1, id: "check", outcome: "failed", exit_code: 3 }] },
    "att_t/logs?after=0": page([[0, "10 %\r100 %\n"], [1, "\x1b[3"]], 2),
    "att_t/logs?after=2": page([[1, "1merror\x1b[0m: broken\n"]]),
  });
  assert.equal(
    await all(runText(run([job("lint", "passed", "att_l"), job("test", "failed", "att_t"), job("deploy", "skipped", null)]), read)),
    `acme/app #7: Failed
Fix it
Branch main, commit abc

===== test: Failed, took 1:05, attempt 2 =====

--- prepare: Passed ---
100 %

--- check: Failed, exit code 3 ---
error: broken

===== lint: Passed, took 1:05 =====

--- Step 1 ---
fine

===== deploy: Skipped, took 1:05 =====
`,
  );
});

test("a log that is gone is named, and one that cannot be read cuts the text off", async () => {
  const jobs = [job("old", "failed", "att_o"), job("none", "infra_failed", "att_n")];
  const answers = { "att_o/steps": NONE, "att_o/logs?after=0": { ...page([]), expired_ms: 5 }, "att_n/steps": NONE };
  const text = await all(runText(run(jobs), reading(answers)));
  assert.match(text, /old: Failed.*\n\(This log was deleted\. Its storage time was over on 1970-01-01\./);
  assert.match(text, /none: Infrastructure failed.*\n\(This job left no log\.\)/);
  const cut = reading({ ...answers, "att_o/logs?after=0": page([[0, "a\n"]], 1) });
  await assert.rejects(all(runText(run(jobs), cut)), /not found/);
});

test("a line without an end is passed on in parts", async () => {
  const pages = Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`att_o/logs?after=${i}`, page([[0, "z".repeat(40_000)]], i === 4 ? null : i + 1)]));
  const parts: number[] = [];
  let text = "";
  for await (const part of runText(run([job("old", "failed", "att_o")]), reading({ "att_o/steps": NONE, ...pages }))) {
    parts.push(part.length);
    text += part;
  }
  assert.ok(Math.max(...parts) < 200_000 && parts.length > 4);
  assert.equal(text.match(/z/g)!.length, 200_000);
});
