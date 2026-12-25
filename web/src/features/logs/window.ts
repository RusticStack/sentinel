/**
 * The part of a log the browser holds: one contiguous range of frames as lines. It grows at either end and gives up
 * lines at the other, so a log of any size takes the same memory.
 */
import type { LogFrame } from "@/api/types.ts";
import { plain, settled } from "./ansi.ts";

export const LIMITS = {
  lines: 100_000,
  chars: 16 << 20,
  /** Output without newlines is broken into lines of about this many characters, or one line could outgrow the rest. */
  line: 256 << 10,
};

export type LineKind = "stdout" | "stderr" | "step" | "gap";

export interface Line {
  kind: LineKind;
  step: number;
  /** The frame the line starts in, and which of that frame's lines it is: together the line's permanent name. */
  seq: number;
  row: number;
  /** The last frame that added to the line. */
  last: number;
  text: string;
  /** No newline seen yet: the stream's next frame continues it. */
  open: boolean;
  /** 1-based number in the whole log; 0 while unknown because the lines before it were never read. */
  number: number;
}

/** A half-written line is continued if at most this many lines, of the other stream, came in between. */
const LOOK_BACK = 64;

type Gaps = [number, number][];

const isOutput = (line: Line) => line.kind === "stdout" || line.kind === "stderr";

export class LogWindow {
  lines: Line[] = [];
  chars = 0;
  /** Frames after `from` up to and including `to` are held. */
  from: number;
  to: number;

  constructor(after = 0) {
    this.from = after;
    this.to = after;
  }

  /** Adds frames that follow the held ones. */
  append(frames: LogFrame[], gaps: Gaps): void {
    for (const frame of frames) {
      if (frame.seq <= this.to) continue;
      this.#gap(gaps, this.to, frame.seq, frame.step);
      if (this.lines.at(-1)?.step !== frame.step || !this.lines.length) this.#push("step", frame.step, frame.seq, -1, "", false);
      const pieces = frame.text.split("\n");
      // Text that ends in a newline ends its last line; it does not begin an empty one.
      const ended = pieces.at(-1) === "";
      if (ended) pieces.pop();
      for (let row = 0; row < pieces.length; row++) {
        const open = row === pieces.length - 1 && !ended;
        const before = row === 0 ? this.#openLine(frame.stream) : undefined;
        if (before && before.text.length < LIMITS.line) {
          before.text += pieces[row]!;
          before.last = frame.seq;
          before.open = open;
          this.chars += pieces[row]!.length;
        } else this.#push(frame.stream, frame.step, frame.seq, row, pieces[row]!, open);
      }
      this.to = frame.seq;
    }
  }

  /** Adds frames that come before the held ones; `after` is where the read of them began. Returns the lines gained. */
  prepend(frames: LogFrame[], gaps: Gaps, after: number): number {
    const held = this.lines.length;
    const earlier = new LogWindow(after);
    earlier.append(frames.filter((frame) => frame.seq <= this.from), gaps);
    const first = this.lines[0];
    if (first && earlier.lines.length) {
      earlier.#gap(gaps, earlier.to, first.seq, first.step);
      // The header at the top of a window repeats when its step in fact began earlier.
      const continues = earlier.lines.at(-1)!.step === first.step;
      if (first.kind === "step" && continues) this.#drop(0, 1);
      for (const stream of continues ? (["stdout", "stderr"] as const) : []) {
        const start = earlier.#openLine(stream);
        const index = this.lines.slice(0, LOOK_BACK).findIndex((line) => line.kind === stream || line.kind === "step");
        const rest = this.lines[index];
        if (!start || rest?.kind !== stream || rest.row !== 0) continue;
        start.text += rest.text;
        start.last = rest.last;
        start.open = rest.open;
        earlier.chars += rest.text.length;
        this.#drop(index, 1);
      }
    }
    this.lines = earlier.lines.concat(this.lines);
    this.chars += earlier.chars;
    this.from = after;
    this.#number(this.lines.length - held);
    return this.lines.length - held;
  }

  /** Gives up lines at the start until the bounds hold again. Returns how many went. */
  trimStart(): number {
    const target = this.#excess((i) => this.lines[i]!);
    if (!target) return 0;
    let last = 0;
    for (let i = 0; i < this.lines.length - 1; i++) {
      last = Math.max(last, this.lines[i]!.last);
      // Only between frames: a frame cut in half could not be read back whole.
      if (i + 1 >= target && this.lines[i + 1]!.seq > last) {
        this.#drop(0, i + 1);
        this.from = last;
        return i + 1;
      }
    }
    return 0;
  }

  /** Gives up lines at the end until the bounds hold again. Returns how many went. */
  trimEnd(): number {
    const target = this.#excess((i) => this.lines[this.lines.length - 1 - i]!);
    if (!target) return 0;
    let last = 0;
    const reach = this.lines.map((line) => (last = Math.max(last, line.last)));
    for (let keep = this.lines.length - target; keep > 0; keep--) {
      if (this.lines[keep]!.seq > reach[keep - 1]!) {
        const gone = this.lines.length - keep;
        this.#drop(keep, gone);
        this.to = reach[keep - 1]!;
        return gone;
      }
    }
    return 0;
  }

  /** The index of a line by its name; of a frame's nearest line when that one is not there. -1 outside the window. */
  find(seq: number, row = 0): number {
    let low = 0;
    let high = this.lines.length;
    // Lines are in order of the frame they start in.
    while (low < high) {
      const middle = (low + high) >> 1;
      if (this.lines[middle]!.seq < seq) low = middle + 1;
      else high = middle;
    }
    let best = -1;
    for (let i = low; i < this.lines.length && this.lines[i]!.seq === seq; i++) {
      if (!isOutput(this.lines[i]!)) continue;
      best = i;
      if (this.lines[i]!.row >= row) return i;
    }
    if (best >= 0 || low === 0 || this.lines[low - 1]!.last < seq) return best;
    return low - 1;
  }

  #openLine(stream: LogFrame["stream"]): Line | undefined {
    for (let i = this.lines.length - 1, seen = 0; i >= 0 && seen < LOOK_BACK; i--, seen++) {
      const line = this.lines[i]!;
      if (line.kind === "step") return undefined;
      if (line.kind === stream) return line.open ? line : undefined;
    }
    return undefined;
  }

  #gap(gaps: Gaps, after: number, before: number, step: number) {
    for (const [from, to] of gaps) {
      if (from <= after || to >= before) continue;
      const text = from === to ? `Frame ${from} was never stored` : `Frames ${from} to ${to} were never stored`;
      this.#push("gap", step, from, -1, text, false);
      this.lines.at(-1)!.last = to;
    }
  }

  #push(kind: LineKind, step: number, seq: number, row: number, text: string, open: boolean) {
    const line: Line = { kind, step, seq, row, last: kind === "step" ? seq - 1 : seq, text, open, number: 0 };
    if (isOutput(line)) {
      const before = this.lines.findLast(isOutput);
      line.number = before ? before.number && before.number + 1 : this.from === 0 ? 1 : 0;
    }
    this.lines.push(line);
    this.chars += text.length;
  }

  /** Numbers the first `gained` lines back from the ones that follow, or everything once the start is held. */
  #number(gained: number) {
    if (this.from === 0) {
      let number = 0;
      for (const line of this.lines) if (isOutput(line)) line.number = ++number;
      return;
    }
    let number = this.lines.find((line, i) => i >= gained && isOutput(line))?.number ?? 0;
    for (let i = gained - 1; i >= 0; i--) if (isOutput(this.lines[i]!)) this.lines[i]!.number = number && --number;
  }

  #drop(at: number, n: number) {
    for (const line of this.lines.splice(at, n)) this.chars -= line.text.length;
  }

  /** How many lines to give up, a quarter of the bound at a time so that trimming stays rare. */
  #excess(at: (i: number) => Line): number {
    if (this.lines.length <= LIMITS.lines && this.chars <= LIMITS.chars) return 0;
    let chars = this.chars;
    let n = 0;
    while (n < this.lines.length - 1 && (this.lines.length - n > LIMITS.lines * 0.75 || chars > LIMITS.chars * 0.75)) {
      chars -= at(n++).text.length;
    }
    return n;
  }
}

/** The text of a line as a reader sees it, without escapes. */
export const visibleText = (line: Line) => plain(settled(line.text));
