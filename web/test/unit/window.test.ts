import assert from "node:assert/strict";
import { test } from "node:test";
import type { LogFrame } from "../../src/api/types.ts";
import { LIMITS, LogWindow, type Stretch } from "../../src/features/logs/window.ts";

const frame = (seq: number, text: string, extra: Partial<LogFrame> = {}): LogFrame => ({ seq, step: 0, stream: "stdout", text, ...extra });
/** The frames as one stretch, starting on the line that `before` ends on. */
const stretch = (frames: LogFrame[], before: LogFrame[] = []): Stretch => ({
  frames,
  first_line: frames.length ? before.reduce((line, { text }) => line + text.split("\n").length - 1, 1) : null,
});
const texts = (window: LogWindow) => window.lines.map(({ kind, text }) => (kind === "step" ? "#" : kind === "gap" ? "!" : text));
const names = (window: LogWindow) => window.lines.map(({ seq, row }) => `${seq}.${row}`);

/** Every line of the window in full, to compare windows that got there on different ways. */
const all = (window: LogWindow) => window.lines.map((line) => ({ ...line }));

test("frames become numbered lines, joined across frames per stream", () => {
  const window = new LogWindow();
  window.append(stretch([frame(1, "one\ntw"), frame(2, "err", { stream: "stderr" }), frame(3, "o\n\nthree"), frame(4, "or\n", { stream: "stderr" })]), []);
  assert.deepEqual(texts(window), ["#", "one", "two", "error", "", "three"]);
  assert.deepEqual(names(window), ["1.-1", "1.0", "1.1", "2.0", "3.1", "3.2"]);
  // "err" was written into the second line, so both have its number.
  assert.deepEqual(window.lines.map(({ number }) => number), [0, 1, 2, 2, 3, 4]);
  assert.equal(window.to, 4);
});

test("a repeated page adds nothing", () => {
  const window = new LogWindow();
  window.append(stretch([frame(1, "a\n"), frame(2, "b\n")]), []);
  window.append(stretch([frame(2, "b\n"), frame(3, "c\n")], [frame(1, "a\n")]), []);
  assert.deepEqual(texts(window), ["#", "a", "b", "c"]);
  assert.deepEqual(window.lines.map(({ number }) => number), [0, 1, 2, 3]);
});

test("steps and missing frames are marked where they are", () => {
  const window = new LogWindow();
  window.append(stretch([frame(1, "a\n"), frame(5, "b\n"), frame(6, "c\n", { step: 1 })]), [[2, 4]]);
  assert.deepEqual(texts(window), ["#", "a", "!", "b", "#", "c"]);
  assert.match(window.lines[2]!.text, /2 to 4/);
});

test("reading backwards gives the same lines as reading forwards", () => {
  const frames = Array.from({ length: 60 }, (_, i) => {
    const seq = i + 1;
    // Pieces that split lines in every way, on two streams, over three steps.
    const text = ["alpha\nbe", "ta\n", "gam", "ma", "\n", "delta\n\n"][i % 6]!;
    return frame(seq, text, { step: Math.floor(i / 20), stream: i % 5 === 4 ? "stderr" : "stdout" });
  });
  const forward = new LogWindow();
  forward.append(stretch(frames), []);
  for (const size of [1, 7, 20, 59]) {
    const backward = new LogWindow(60);
    for (let at = 60; at > 0; ) {
      const after = Math.max(0, at - size);
      backward.prepend([stretch(frames.slice(after, at), frames.slice(0, after))], [], after);
      at = after;
    }
    assert.deepEqual(all(backward), all(forward), `in pages of ${size}`);
    assert.equal(backward.chars, forward.chars);
  }
});

test("lines are numbered from the start of the log wherever reading begins", () => {
  const window = new LogWindow(700);
  window.append({ frames: [frame(701, "a\nb"), frame(702, "c\n")], first_line: 40_000 }, []);
  assert.deepEqual(window.lines.map(({ number, text }) => [number, text]), [[0, ""], [40_000, "a"], [40_001, "bc"]]);
});

test("a window stays within its bounds and can be read back at either end", () => {
  const lines = (seq: number) => frame(seq, `${Array.from({ length: 100 }, (_, i) => `line ${seq}.${i}`).join("\n")}\n`);
  const window = new LogWindow();
  let seq = 0;
  for (; seq < 3000; ) {
    window.append({ frames: Array.from({ length: 50 }, () => lines(++seq)), first_line: (seq - 50) * 100 + 1 }, []);
    window.trimStart();
    assert.ok(window.lines.length <= LIMITS.lines);
  }
  assert.ok(window.from > 0);
  const first = window.lines[0]!;
  assert.equal(first.number, window.from * 100 + 1, "numbers go on counting from the start of the log");

  const { from } = window;
  while (window.from > 0) {
    const after = Math.max(0, window.from - 50);
    const gained = window.prepend([{ frames: Array.from({ length: window.from - after }, (_, i) => lines(after + 1 + i)), first_line: after * 100 + 1 }], [], after);
    assert.ok(gained > 0);
    window.trimEnd();
    assert.ok(window.lines.length <= LIMITS.lines);
  }
  assert.ok(window.to < 3000, "the far end was given up");
  assert.equal(window.lines.find(({ row }) => row === 0)!.number, 1);
  assert.ok(from > window.to - LIMITS.lines);
});

test("a stream without a newline cannot grow one line without end", () => {
  const window = new LogWindow();
  for (let seq = 1; seq <= 400; seq++) {
    window.append(stretch([frame(seq, "x".repeat(64 << 10))]), []);
    window.trimStart();
  }
  assert.ok(window.chars <= LIMITS.chars);
  assert.ok(Math.max(...window.lines.map(({ text }) => text.length)) <= LIMITS.line + (64 << 10));
});

test("a line is found by its name, and by a frame that only continued it", () => {
  const window = new LogWindow();
  window.append(stretch([frame(3, "a\nb"), frame(4, "b2"), frame(5, "b3\nc\n")]), []);
  assert.equal(window.lines[window.find(3, 1)]!.text, "bb2b3");
  assert.equal(window.lines[window.find(4)]!.text, "bb2b3");
  assert.equal(window.lines[window.find(5, 1)]!.text, "c");
  assert.equal(window.lines[window.find(5, 9)]!.text, "c");
  assert.equal(window.find(99), -1);
});
