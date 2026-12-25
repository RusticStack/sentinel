import type { LogFrame, LogPage, LogMatches } from "../../src/api/types.ts";

/** A log the fake serves: held in memory, or computed frame by frame so that a huge one costs nothing. */
export interface FakeLog {
  /** The last frame's number. */
  last(): number;
  frame(seq: number): LogFrame | null;
  complete: boolean;
  gaps: [number, number][];
}

export class GrowingLog implements FakeLog {
  frames: LogFrame[] = [];
  complete = false;
  gaps: [number, number][] = [];
  #waiting = new Set<() => void>();

  last = () => this.frames.at(-1)?.seq ?? 0;
  frame = (seq: number) => this.frames.find((frame) => frame.seq === seq) ?? null;

  add(step: number, text: string, stream: LogFrame["stream"] = "stdout") {
    this.frames.push({ seq: this.last() + 1, step, stream, text });
    this.#wake();
    return this;
  }

  finish() {
    this.complete = true;
    this.#wake();
    return this;
  }

  #wake() {
    for (const wake of this.#waiting) wake();
    this.#waiting.clear();
  }

  changed(ms: number, signal: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.#waiting.delete(done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.#waiting.add(done);
      signal.addEventListener("abort", done, { once: true });
    });
  }
}

const LINES_PER_FRAME = 200;

/** Line `n` (from 1) of the computed log. Every line is as long as the next, so its size is exact. */
export const bulkLine = (n: number) => `${String(n).padStart(9, "0")} compiling crate ${String(n % 977).padStart(3, "0")} of the workspace with all features enabled, ok`;

export function bulkLog(bytes: number): FakeLog & { lines: number } {
  const perFrame = (bulkLine(1).length + 1) * LINES_PER_FRAME;
  const last = Math.ceil(bytes / perFrame);
  return {
    lines: last * LINES_PER_FRAME,
    last: () => last,
    complete: true,
    gaps: [],
    frame(seq) {
      if (seq < 1 || seq > last) return null;
      let text = "";
      for (let i = 1; i <= LINES_PER_FRAME; i++) text += `${bulkLine((seq - 1) * LINES_PER_FRAME + i)}\n`;
      return { seq, step: seq < 3 ? 0 : 1, stream: "stdout", text };
    },
  };
}

const PAGE_BYTES = 1 << 20;

/** One page as the controller cuts it: at the frame limit or at 1 MiB, whichever comes first. */
export function page(log: FakeLog, attempt: string, query: URLSearchParams): LogPage {
  const limit = Math.min(500, Number(query.get("limit") ?? 100));
  const step = query.has("step") ? Number(query.get("step")) : null;
  const line = query.get("line");
  // The fake looks up only the one line the interface asks for: one past the end.
  const after = line ? log.last() : Number(query.get("after") ?? 0);
  const frames: LogFrame[] = [];
  let size = 0;
  let next_after: number | null = null;
  for (let seq = after + 1; seq <= log.last(); seq++) {
    const frame = log.frame(seq);
    if (!frame || (step !== null && frame.step !== step)) continue;
    if (frames.length >= limit || (frames.length && size + frame.text.length > PAGE_BYTES)) {
      next_after = frames.at(-1)!.seq;
      break;
    }
    size += frame.text.length;
    frames.push(frame);
  }
  return {
    attempt,
    frames,
    complete: log.complete,
    gaps: log.gaps,
    next_after,
    next: "cursor",
    step_done: false,
    seek: line ? { line: Number(line), after, found: false, exact: true, complete: log.complete } : null,
  };
}

const SCAN_BYTES = 4 << 20;

export function search(log: FakeLog, attempt: string, query: URLSearchParams): LogMatches {
  const needle = query.get("q")!;
  const limit = Number(query.get("limit") ?? 100);
  const matches: LogFrame[] = [];
  let scanned = 0;
  let next_after: number | null = null;
  for (let seq = Number(query.get("after") ?? 0) + 1; seq <= log.last(); seq++) {
    const frame = log.frame(seq);
    if (!frame) continue;
    for (const text of frame.text.split("\n")) if (text.includes(needle)) matches.push({ ...frame, text });
    scanned += frame.text.length;
    if ((matches.length >= limit || scanned >= SCAN_BYTES) && seq < log.last()) {
      next_after = seq;
      break;
    }
  }
  return { attempt, matches, next_after, next_carry: null, complete: log.complete };
}
