import type { Loaded } from "@/api/loaded.ts";
import type { FailureReason, LogPage, SourceExcerpt } from "@/api/types.ts";
import { plain, settled } from "../logs/ansi.ts";

/** Lines around a failure, of the file it names or else of the log. */
export interface Excerpt {
  of: "source" | "log";
  first: number;
  marked: number | null;
  lines: string[];
  /** The log ends with these lines. */
  last: boolean;
}

const BEFORE = 4;
const AFTER = 2;
const LOG_LINES = 8;
/** Frames before the one that is asked for: a line is mostly a frame of its own. */
const FRAMES = 9;

/** How many lines there will be, so that their place can be kept while they are read. */
export const linesOf = (reason: FailureReason) => (reason.path && reason.line ? Math.min(BEFORE, reason.line - 1) + 1 + AFTER : LOG_LINES);

type Read = <T>(path: string) => Promise<Loaded<T>>;

/** Never fails: without its lines a failure still has its message and its log. */
export async function readExcerpt(read: Read, reason: FailureReason): Promise<Excerpt | null> {
  if (reason.path && reason.line) {
    const source = await read<SourceExcerpt>(`/api/v1/attempts/${reason.attempt}/source`);
    if (source.ok) return aroundSource(source.value);
  }
  if (reason.log_seq === null) return null;
  const page = await read<LogPage>(`/api/v1/attempts/${reason.attempt}/logs?after=${Math.max(0, reason.log_seq - FRAMES)}&limit=${2 * FRAMES}`);
  return page.ok ? aroundLog(page.value, reason, linesOf(reason)) : null;
}

export function aroundSource({ first_line, line, lines }: SourceExcerpt): Excerpt {
  const from = Math.max(first_line, line - BEFORE);
  const cut = lines.slice(from - first_line, line + AFTER + 1 - first_line);
  // What all of them are indented by says nothing here and costs a phone half its width.
  const depth = Math.min(...cut.filter((text) => text.trim()).map((text) => text.length - text.trimStart().length));
  return { of: "source", first: from, marked: line, lines: cut.map((text) => text.slice(depth)), last: false };
}

/** Whether a line is the error, and not only where the output ends. */
export const isTold = (kind: FailureReason["kind"], line: string) => kind !== "output" || /error/i.test(line);

/** What the marked line says, for a heading: "error: " is what the page says already. */
export function saying({ first, marked, lines }: Excerpt): string | null {
  return (marked !== null && lines[marked - first]?.trim().replace(/^error:\s*/i, "")) || null;
}

export function aroundLog({ frames, first_line, next_after }: LogPage, { kind, step, log_line }: FailureReason, count: number): Excerpt | null {
  if (first_line === null) return null;
  const lines = frames.map(({ text }) => text).join("").split("\n");
  if (lines.at(-1) === "") lines.pop();
  // Which step a line belongs to: that of the frame it starts in.
  const steps: number[] = [];
  let open = false;
  for (const frame of frames) {
    const starts = frame.text.split("\n").length - (frame.text.endsWith("\n") ? 1 : 0) - (open ? 1 : 0);
    for (let i = 0; i < starts; i++) steps.push(frame.step);
    open = !frame.text.endsWith("\n");
  }
  let [from, to] = [0, lines.length];
  if (step) {
    while (from < to && steps[from] !== step.index) from++;
    while (to > from && steps[to - 1] !== step.index) to--;
    if (from === to) [from, to] = [0, lines.length];
  }
  const marked = log_line === null ? to - 1 : Math.min(to - 1, Math.max(from, log_line - first_line));
  // Without a report the controller names the last line that has an error in it, or else the last line, which says nothing.
  const says = log_line !== null && isTold(kind, lines[marked]!);
  // Most of what follows an error is what it led to; what came before it says where it was.
  const end = Math.min(to, Math.max(from + count, marked + 1 + Math.floor(count / 2)));
  const start = Math.max(from, end - count);
  return {
    of: "log",
    first: first_line + start,
    marked: says ? log_line : null,
    lines: lines.slice(start, end).map((text) => plain(settled(text))),
    last: end === to && (to < lines.length || next_after === null),
  };
}
