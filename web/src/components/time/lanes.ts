import type { JobShape } from "@/api/types.ts";
import { type Look, lookOf } from "../../lib/states.ts";

/** A job on the axis of its run: when it could start, had a worker, began its first step, ended. Null: not yet, or not measured. */
export interface Lane {
  name: string;
  look: Look;
  ready: number | null;
  start: number | null;
  work: number | null;
  end: number | null;
}

export const lanesOf = (jobs: JobShape[]): Lane[] => jobs.map(([name, state, ready, start, work, end]) => ({ name, look: lookOf(state), ready, start, work, end }));

/** Waiting shorter than this is how a job starts, not something to see. */
export const WAIT_MS = 1500;

/**
 * How many lanes were busy at once, in `bins` equal parts of the axis, separately for each of `kinds` kinds. `until` is
 * where the lanes without an end stand now.
 */
export function busyAtOnce(lanes: Lane[], axis: number, bins: number, until: number, kinds: number, kindOf: (lane: Lane) => number): number[][] {
  const out = Array.from({ length: kinds }, () => Array<number>(bins).fill(0));
  for (const lane of lanes) {
    if (lane.start === null) continue;
    const row = out[kindOf(lane)]!;
    // The bin of its middle at least, so that a short job is seen.
    const end = Math.max(lane.start, lane.end ?? until);
    const first = Math.floor((lane.start / axis) * bins);
    const last = Math.max(first, Math.ceil((end / axis) * bins) - 1);
    for (let bin = first; bin <= last && bin < bins; bin++) row[bin]!++;
  }
  return out;
}

/** The outline of a row of bars that stand on `base`, as one path in units of bins and lanes from the top `height`. */
export function outline(counts: number[], base: number[], height: number): string {
  let path = "";
  for (let bin = 0; bin < counts.length; bin++) {
    if (!counts[bin]) continue;
    let end = bin;
    while (counts[end + 1] === counts[bin] && base[end + 1] === base[bin]) end++;
    path += `M${bin} ${height - base[bin]!}H${end + 1}V${height - base[bin]! - counts[bin]!}H${bin}Z`;
    bin = end;
  }
  return path;
}

export const isBad = (look: Look) => look === "failed" || look === "timed-out" || look === "infra";
