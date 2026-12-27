import type { LogPage } from "@/api/types.ts";

/** Text that is sent with the page before the frame it opens at, and after it: some screens, whatever a frame holds. */
const BEFORE = 12_000;
const AFTER = 24_000;

/** The part of what was read that is worth sending: around a frame, or without one the end. The rest is read when it is needed. */
export function around({ page, after }: { page: LogPage; after: number }, seq: number | null): { page: LogPage; after: number } {
  const { frames } = page;
  const found = seq === null ? frames.length - 1 : frames.findLastIndex((frame) => frame.seq <= seq);
  const at = Math.max(0, found);
  // One frame before and one after it always: a line is read with what led to it, and what follows the step stays below.
  let from = Math.max(0, at - 1);
  for (let left = seq === null ? AFTER : BEFORE; from > 0 && (left -= frames[from - 1]!.text.length) >= 0; ) from--;
  let to = Math.min(frames.length, at + 2);
  for (let left = AFTER; to < frames.length && (left -= frames[to]!.text.length) >= 0; ) to++;
  const dropped = frames.slice(0, from).reduce((lines, { text }) => lines + text.split("\n").length - 1, 0);
  return {
    page: {
      ...page,
      frames: frames.slice(from, to),
      first_line: page.first_line === null ? null : page.first_line + dropped,
      ...(to < frames.length ? { next_after: frames[to - 1]!.seq, step_done: false, complete: page.complete } : null),
    },
    after: from > 0 ? frames[from]!.seq - 1 : after,
  };
}
