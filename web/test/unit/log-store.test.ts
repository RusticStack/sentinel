import assert from "node:assert/strict";
import { test } from "node:test";
import type { LogChunk } from "../../src/api/live.ts";
import type { LogFrame, LogPage } from "../../src/api/types.ts";
import { columns, HEAD, LogDocument, ROW } from "../../src/features/logs/document.ts";
import { around } from "../../src/features/logs/given.ts";
import { beforeStep, density, frameAt, linesOf, type Points, storedAt } from "../../src/features/logs/outline.ts";
import { LogStore, type StoreOptions, stepOf } from "../../src/features/logs/store.ts";
import { LogWindow } from "../../src/features/logs/window.ts";
import { rowEnds } from "../../src/features/logs/wrap.ts";
import { GrowingLog, page, stretch } from "../fake/log.ts";

const POINTS: Points = [[1, 1, 20, 1000, 0], [2, 2, 40, 2000, 0], [10, 90, 900, 3000, 1], [50, 490, 9000, 13_000, 1], [51, 491, 9100, 13_100, 2]];

test("an outline says where a step begins and how much it wrote", () => {
  assert.equal(beforeStep(POINTS, 0), 0);
  assert.equal(beforeStep(POINTS, 1), 2);
  assert.deepEqual(linesOf(POINTS, 0), { lines: 2, exact: false });
  assert.deepEqual(linesOf(POINTS, 1), { lines: 488, exact: false });
  assert.deepEqual(linesOf(POINTS, 2), { lines: 1, exact: true });
  assert.equal(linesOf(POINTS, 3), null);
  assert.equal(storedAt(POINTS, 11), 13_000);
  assert.equal(frameAt(POINTS, 8000), 30);
  const parts = density(POINTS, 13, 0, 13_100);
  assert.equal(Math.round(parts.reduce((a, b) => a + b)), 491);
});

test("columns are counted as a terminal counts them", () => {
  assert.deepEqual(columns("abc"), { columns: 3, sure: true });
  assert.deepEqual(columns("ab\tc"), { columns: 9, sure: false });
  assert.equal(columns("日本").columns, 4);
});

test("a line goes on after a space or a part of a name, and inside a word only when it must", () => {
  const rows = (text: string, columns: number) => rowEnds(text, columns).map((end, i, all) => text.slice(all[i - 1] ?? 0, end));
  assert.deepEqual(rows("a retried delivery", 12), ["a retried ", "delivery"]);
  assert.deepEqual(rows("crates/intake/src/delivery.rs:214:9", 14), ["crates/intake/", "src/delivery.", "rs:214:9"]);
  assert.deepEqual(rows("store::dispatch::offer_lease", 12), ["store::", "dispatch::", "offer_lease"]);
  assert.deepEqual(rows("run --no-cache-from", 9), ["run --no-", "cache-", "from"]);
  assert.deepEqual(rows("took 12.75 s", 8), ["took ", "12.75 s"]);
  assert.deepEqual(rows("x".repeat(25), 10), ["x".repeat(10), "x".repeat(10), "x".repeat(5)]);
  // Spaces stay behind the word before them, however many there are.
  assert.deepEqual(rows("ab      cd", 4), ["ab      ", "cd"]);
  assert.deepEqual(rows("日本語 text", 6), ["日本語 ", "text"]);
  assert.deepEqual(rows("", 6), [""]);
});

const frame = (seq: number, step: number, text: string): LogFrame => ({ seq, step, stream: "stdout", text });

test("a place is found and kept whether lines wrap or not", () => {
  const doc = new LogDocument();
  doc.of(1);
  const section = doc.of(0);
  assert.deepEqual(doc.sections.map(({ step }) => step), [0, 1]);
  section.window = new LogWindow();
  section.open = section.begun = section.ended = true;
  section.window.append({ frames: [frame(1, 0, `${"x".repeat(25)}\nshort\n${"y".repeat(11)}\nlast\n`)], first_line: 1 }, []);
  doc.layout();
  assert.equal(doc.height, 2 * HEAD + 4 * ROW);
  const anchor = doc.anchor(ROW + 5)!;
  assert.deepEqual(anchor.line, { seq: 1, row: 1 });
  doc.columns = 10;
  doc.layout();
  // Three rows, one, two and one.
  assert.equal(doc.height, 2 * HEAD + 7 * ROW);
  assert.deepEqual([0, 2, 3, 4, 5, 6].map((row) => doc.at(HEAD + row * ROW)!.index), [0, 0, 1, 2, 2, 3]);
  assert.equal(doc.place(anchor), doc.topOf(section, 1) - HEAD + 5);
});

test("a page sends the text around a line and says where the rest goes on", () => {
  const frames = Array.from({ length: 100 }, (_, i) => frame(i + 11, 0, `${"x".repeat(999)}\n`));
  const read = { page: { frames, first_line: 11, next_after: null, complete: true, gaps: [], step_done: true } as never as LogPage, after: 10 };
  const middle = around(read, 60);
  assert.deepEqual([middle.after, middle.page.first_line, middle.page.frames.at(0)!.seq, middle.page.frames.at(-1)!.seq, middle.page.next_after], [46, 47, 47, 85, 85]);
  const end = around(read, null);
  assert.deepEqual([end.after, end.page.frames.at(-1)!.seq, end.page.next_after], [84, 110, null]);
  assert.deepEqual(around({ ...read, page: { ...read.page, frames: [] } }, 60).page.frames, []);
  // One frame of any size is sent whole.
  assert.equal(around({ page: { ...read.page, frames: [frame(1, 0, "y".repeat(1e5))] }, after: 0 }, 1).page.frames.length, 1);
});

test("a page is cut to one step with the right line numbers", () => {
  const cut = stepOf({ frames: [frame(1, 0, "a\nb\n"), frame(2, 1, "c\n")], first_line: 7 }, 1);
  assert.deepEqual([cut.first_line, cut.frames.length], [9, 1]);
});

/** A store over a log of the fake, with every request it makes. */
function over(log: GrowingLog, options: Partial<StoreOptions> = {}) {
  const asked: string[] = [];
  const store = new LogStore({
    attempt: "att",
    steps: [],
    live: !log.complete,
    complete: log.complete,
    points: [],
    given: null,
    open: [],
    selection: null,
    start: "start",
    say: () => {},
    read: async (path) => {
      asked.push(path);
      return { ok: true, value: page(log, "att", new URLSearchParams(path.split("?")[1])) as LogPage };
    },
    async *follow(_, after, { signal }): AsyncGenerator<LogChunk> {
      asked.push(`stream ${after}`);
      for (let at = after; !signal.aborted; ) {
        const next = stretch(log, at);
        if (next) {
          at = next.last;
          yield { ...next, complete: false };
        } else if (log.complete) return yield { frames: [], first_line: null, gaps: log.gaps, complete: true };
        else await new Promise((resolve) => setTimeout(resolve, 5));
      }
    },
    ...options,
  });
  return { store, asked, texts: () => store.doc.sections.map(({ window }) => window?.lines.map(({ text }) => text) ?? null) };
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 40));

const threeSteps = () => new GrowingLog().add(0, "a\n").add(1, "b1\n").add(1, "b2\n").add(2, "c\n");

test("only what is open is read, and a folded step is let go of", async () => {
  const { store, texts, asked } = over(threeSteps().finish(), { steps: [0, 1, 2].map((index) => ({ index, id: String(index) })) });
  store.start();
  await settle();
  assert.deepEqual(asked, []);
  store.toggle(1);
  await settle();
  assert.deepEqual(texts(), [null, ["b1", "b2"], null]);
  assert.ok(store.doc.of(1).begun && store.doc.of(1).ended);
  store.toggle(1);
  assert.deepEqual(texts(), [null, null, null]);
  store.stop();
});

test("a followed log goes from step to step without losing or repeating a line", async () => {
  const log = threeSteps();
  const { store, texts } = over(log, { start: "end" });
  store.start();
  await settle();
  assert.ok(store.following);
  assert.deepEqual(texts().at(-1), ["c"]);
  log.add(2, "c2\n").add(3, "d\n");
  await settle();
  assert.deepEqual(texts().slice(-2), [["c", "c2"], ["d"]]);
  assert.ok(store.doc.of(2).ended && store.doc.of(3).open);
  log.lose(2).finish();
  await settle();
  assert.ok(store.complete && !store.following);
  assert.equal(store.doc.of(3).window!.lines.at(-1)!.kind, "gap");
  store.stop();
});

test("lines that come fast are drawn together, and none is lost", async () => {
  const log = threeSteps();
  const { store, texts } = over(log, { start: "end" });
  store.start();
  await settle();
  let drawn = 0;
  store.subscribe(() => void drawn++);
  const words = Array.from({ length: 40 }, (_, i) => `line ${i}`);
  for (const word of words) {
    log.add(2, `${word}\n`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.ok(drawn >= 1 && drawn <= 5, `${drawn} times`);
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.deepEqual(texts().at(-1), ["c", ...words]);
  store.stop();
});

test("lines that arrive between a scroll and its event do not undo it", async () => {
  const log = new GrowingLog();
  for (let i = 1; i <= 200; i++) log.add(0, `line ${i}\n`);
  const { store } = over(log.finish(), { open: [0], steps: [{ index: 0, id: "0" }] });
  store.sized(400, 80);
  store.start();
  await settle();
  store.scrolled(2000);
  store.goal = null;
  // The browser is there already, and the store has not been told.
  store.placed = () => 1000;
  store.change(() => {});
  assert.equal(store.top, 1000);
  assert.equal(store.goal, null);
  store.stop();
});

test("a line is brought to the screen in whatever step it is, and a range is read as text", async () => {
  const { store } = over(threeSteps().finish());
  store.start();
  await store.show({ seq: 3, row: 0 }, { select: { from: { seq: 2, row: 0 }, to: { seq: 4, row: 0 } } });
  assert.ok(store.doc.of(1).open);
  assert.equal(store.selected(), null);
  assert.equal(await store.selectedText(), "b1\nb2\nc");
  store.stop();
});
