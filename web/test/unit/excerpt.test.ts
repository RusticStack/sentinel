import assert from "node:assert/strict";
import { test } from "node:test";
import type { FailureReason, LogFrame } from "../../src/api/types.ts";
import { aroundLog, aroundSource, linesOf, readExcerpt, saying } from "../../src/features/runs/excerpt.ts";

const reason: FailureReason = { attempt: "att", kind: "output", step: { index: 1, id: "unit", outcome: "failed", exit_code: 1, signal: null }, message: null, test: null, path: null, line: null, values: [], log_seq: 20, log_line: 20, end_line: 20, no_network: null, group: "g" };
const page = (frames: LogFrame[], first_line: number, next_after: number | null = null) => ({ attempt: "att", first_line, frames, complete: true, gaps: [], next_after, step_done: true });
const frames = (from: number, to: number, step = 1): LogFrame[] => Array.from({ length: to - from + 1 }, (_, i) => ({ seq: from + i, step, stream: "stdout", text: `line ${from + i}\n` }));

test("source keeps its shape without the depth it stands at", () => {
  const lines = ["", "        a", "", "          b", "        c", "        d", "        e", "", "    f"];
  const cut = aroundSource({ attempt: "att", sha: "", path: "a.rs", line: 14, first_line: 9, lines, total_lines: 60 });
  assert.deepEqual(cut, { of: "source", first: 10, marked: 14, lines: ["a", "", "  b", "c", "d", "e", ""], last: false });
  assert.equal(aroundSource({ attempt: "att", sha: "", path: "a.rs", line: 1, first_line: 1, lines: ["x", "y", "z", "w"], total_lines: 4 }).lines.length, 3);
});

test("the end of a step is its last lines, and what later steps wrote is not in it", () => {
  const cut = aroundLog(page([...frames(11, 20), ...frames(21, 23, 2)], 11), reason, 8)!;
  assert.deepEqual([cut.first, cut.lines.length, cut.lines.at(-1), cut.last], [13, 8, "line 20", true]);
});

test("an error further up stands among its own lines", () => {
  const cut = aroundLog(page(frames(11, 28), 11, 28), reason, 8)!;
  assert.ok(cut.lines.includes("line 20") && cut.lines.length === 8);
  assert.equal(cut.last, false);
});

test("a line is marked only when the controller says that it states the error", () => {
  const says = (text: string, over: Partial<FailureReason> = {}) => aroundLog(page([{ seq: 20, step: 1, stream: "stderr", text }], 20), { ...reason, ...over }, 8)!;
  assert.equal(says("sh: 1: pnpm: not found\n").marked, 20);
  assert.equal(saying(says("  error: operation error S3: StatusCode: 403\n")), "operation error S3: StatusCode: 403");
  const silent = says("0 errors\n", { log_seq: null, log_line: null });
  assert.equal(silent.marked, null);
  assert.equal(saying(silent), null);
});

test("without such a line the end of the output is shown", async () => {
  const asked: string[] = [];
  const read = async (path: string) => (asked.push(path), { ok: true, value: page(frames(13, 24), 13) });
  const cut = await readExcerpt(read as never, { ...reason, log_seq: null, log_line: null });
  assert.deepEqual(asked, ["/api/v1/attempts/att/logs?line=13&limit=18"]);
  assert.ok(cut?.marked === null && cut.lines.includes("line 20"));
});

test("colours and overwritten lines are not shown", () => {
  const cut = aroundLog(page([{ seq: 20, step: 1, stream: "stdout", text: "10 %\r\u001b[31m100 %\u001b[0m\n" }], 20), reason, 8)!;
  assert.deepEqual(cut.lines, ["100 %"]);
  assert.equal(aroundLog(page([], null as never), reason, 8), null);
});

test("without the source the log answers, and without both nothing does", async () => {
  const asked: string[] = [];
  const placed = { ...reason, path: "claim_test.go", line: 12 };
  const read = (answers: Record<string, unknown>) => async (path: string) => {
    asked.push(path);
    const found = Object.entries(answers).find(([part]) => path.includes(part));
    return found ? { ok: true, value: found[1] } : { ok: false, error: { status: 404, code: "not_found", message: "" } };
  };
  const cut = await readExcerpt(read({ "/logs": page(frames(11, 29), 11) }) as never, placed);
  assert.deepEqual([cut?.of, cut?.lines.length], ["log", linesOf(placed)]);
  assert.deepEqual(asked, ["/api/v1/attempts/att/source", "/api/v1/attempts/att/logs?after=11&limit=18"]);
  assert.equal(await readExcerpt(read({}) as never, placed), null);
});
