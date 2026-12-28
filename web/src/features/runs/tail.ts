import type { Loaded } from "@/api/loaded.ts";
import type { AttemptId, LogFrame, LogPage } from "@/api/types.ts";
import { plain, settled } from "../logs/ansi.ts";

/** The end of a log that is being written. */
export interface Tail {
  text: string;
  /** The step that wrote last. */
  step: number | null;
  /** The last frame that is in it. */
  to: number;
}

export const NOTHING: Tail = { text: "", step: null, to: 0 };
const FRAMES = 20;
/** Enough for a few long lines, however much a job writes. */
const KEPT = 8192;

export function follow(tail: Tail, frames: LogFrame[]): Tail {
  const last = frames.at(-1);
  if (!last) return tail;
  // Only the end of it is kept, so only the end of it is put together.
  let text = "";
  for (let i = frames.length - 1; i >= 0 && text.length < KEPT; i--) if (frames[i]!.seq > tail.to) text = frames[i]!.text + text;
  return { text: (tail.text + text).slice(-KEPT), step: last.step, to: Math.max(tail.to, last.seq) };
}

/** Its last lines as a terminal shows them, without the empty ones at the end. */
export function lastLines({ text }: Tail, count: number): string[] {
  const lines = text.trimEnd().split("\n");
  return lines.slice(-count).map((line) => plain(settled(line)).trimEnd());
}

type Read = <T>(path: string) => Promise<Loaded<T>>;
/** Past the last line of any log: the controller answers with where the log ends. */
const BEYOND = Number.MAX_SAFE_INTEGER;

/** A log that has not begun, or that could not be read, is followed from its beginning. */
export async function readTail(read: Read, attempt: AttemptId): Promise<Tail> {
  const end = await read<LogPage>(`/api/v1/attempts/${attempt}/logs?line=${BEYOND}&limit=1`);
  if (!end.ok || !end.value.seek) return NOTHING;
  const after = Math.max(0, end.value.seek.after - FRAMES);
  const page = await read<LogPage>(`/api/v1/attempts/${attempt}/logs?after=${after}&limit=${FRAMES}`);
  return page.ok ? follow({ ...NOTHING, to: after }, page.value.frames) : NOTHING;
}
