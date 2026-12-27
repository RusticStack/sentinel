import type { FramesEvent, LogFrame, LogMatches, LogPage } from "../../src/api/types.ts";

/** A log the fake serves: held in memory, or computed frame by frame so that a huge one costs nothing. */
export interface FakeLog {
  /** The last frame's number. */
  last(): number;
  frame(seq: number): LogFrame | null;
  /** The line of the whole log on which a frame starts. */
  lineAt(seq: number): number;
  complete: boolean;
  gaps: [number, number][];
  /** The attempt is over, but the worker was lost before it sent the end. */
  overdue?: boolean;
  /** When retention removed it. */
  expired_ms?: number;
}

const newlines = (text: string) => text.split("\n").length - 1;

export class GrowingLog implements FakeLog {
  frames: LogFrame[] = [];
  complete = false;
  gaps: [number, number][] = [];
  overdue = false;
  expired_ms?: number;
  #last = 0;

  last = () => this.#last;
  frame = (seq: number) => this.frames.find((frame) => frame.seq === seq) ?? null;
  lineAt = (seq: number) => this.frames.reduce((line, frame) => line + (frame.seq < seq ? newlines(frame.text) : 0), 1);

  add(step: number, text: string, stream: LogFrame["stream"] = "stdout") {
    this.frames.push({ seq: ++this.#last, step, stream, text });
    return this;
  }

  /** The next frames never reached the controller. */
  lose(frames: number) {
    this.gaps.push([this.#last + 1, (this.#last += frames)]);
    return this;
  }

  finish() {
    this.complete = true;
    return this;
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
    lineAt: (seq) => (seq - 1) * LINES_PER_FRAME + 1,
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
  if (log.expired_ms) return { attempt, first_line: null, frames: [], complete: true, gaps: [], next_after: null, step_done: true, seek: null, expired_ms: log.expired_ms };
  const limit = Math.min(500, Number(query.get("limit") ?? 100));
  const step = query.has("step") ? Number(query.get("step")) : null;
  const line = query.get("line");
  let after = Number(query.get("after") ?? 0);
  let found = false;
  if (line) {
    after = log.last();
    const end = log.frame(after);
    const lines = end ? log.lineAt(after) + end.text.replace(/\n$/, "").split("\n").length - 1 : 0;
    found = Number(line) <= lines;
    if (found) while (after > 0 && log.lineAt(after) > Number(line)) after--;
    if (found) after--;
  }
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
    first_line: frames[0] ? log.lineAt(frames[0].seq) : null,
    frames,
    complete: log.complete,
    gaps: log.gaps,
    next_after,
    next: "cursor",
    // As the controller says it: the log has moved past the step.
    step_done: step !== null && (log.frame(log.last())?.step ?? 0) > step,
    seek: line ? { line: Number(line), after, found, exact: true, complete: log.complete } : null,
  };
}

const EVENT_BYTES = 64 << 10;

/** What the stream sends next after frame `after`, cut as the controller cuts it; null when it has caught up. */
export function stretch(log: FakeLog, after: number): (FramesEvent & { last: number }) | null {
  const frames: LogFrame[] = [];
  let size = 0;
  for (let seq = after + 1; seq <= log.last() && frames.length < 500; seq++) {
    const frame = log.frame(seq);
    if (!frame) continue;
    if (frames.length && size + frame.text.length > EVENT_BYTES) break;
    size += frame.text.length;
    frames.push(frame);
  }
  if (!frames.length) return null;
  const last = frames.at(-1)!.seq;
  return { first_line: log.lineAt(frames[0]!.seq), frames, gaps: log.gaps.filter(([from, to]) => from > after && to < last), last };
}

const SCAN_BYTES = 4 << 20;

export function search(log: FakeLog, attempt: string, query: URLSearchParams): LogMatches {
  if (log.expired_ms) return { attempt, matches: [], next_after: null, next_carry: null, complete: true, expired_ms: log.expired_ms };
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
