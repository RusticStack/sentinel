import type { LogOutline } from "@/api/types.ts";

/** How a log grew, as the controller tells it: never by the line, and never back in time. */
export type Points = LogOutline["points"];

/** A followed log adds a point with every stretch, so the oldest detail is thinned out. */
const MOST = 1024;

export function addPoint(points: Points, point: Points[number]): Points {
  if (points.length && points.at(-1)![0] >= point[0]) return points;
  const kept = points.length >= MOST ? points.filter((_, i) => i % 2 === 0 || i === points.length - 1) : points;
  return [...kept, point];
}

/** The first point that is not before `is`. */
function first(points: Points, is: (point: Points[number]) => boolean): number {
  let low = 0;
  let high = points.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (is(points[middle]!)) high = middle;
    else low = middle + 1;
  }
  return low;
}

/** When the controller had stored a frame, at the latest. */
export const storedAt = (points: Points, seq: number): number | null => points[Math.min(points.length - 1, first(points, (point) => point[0] >= seq))]?.[3] ?? null;

/** The frame that was being written at a time. */
export function frameAt(points: Points, ms: number): number {
  const i = first(points, (point) => point[3] >= ms);
  const after = points[Math.min(i, points.length - 1)];
  if (!after) return 1;
  const before = points[i - 1];
  if (!before || i === points.length) return after[0];
  return Math.max(1, Math.round(before[0] + ((ms - before[3]) / Math.max(1, after[3] - before[3])) * (after[0] - before[0])));
}

/** From where a read finds the first frame of a step soonest. */
export const beforeStep = (points: Points, step: number): number => points[first(points, (point) => point[4] >= step) - 1]?.[0] ?? 0;

/** How many lines a step wrote, and whether that is exact: its beginning and end lie between two points. */
export function linesOf(points: Points, step: number): { lines: number; exact: boolean } | null {
  const from = first(points, (point) => point[4] >= step);
  const to = first(points, (point) => point[4] > step);
  if (from === to) return null;
  const before = points[from - 1];
  const last = points[to - 1]!;
  const next = points[to];
  return { lines: last[1] - (before?.[1] ?? 0), exact: points[from]![0] === (before?.[0] ?? 0) + 1 && (!next || next[0] === last[0] + 1) };
}

/** How much was written in each of `bins` equal parts of the time from the first point to `end`. */
export function density(points: Points, bins: number, start: number, end: number): number[] {
  const out = Array<number>(bins).fill(0);
  const bin = (ms: number) => Math.min(bins - 1, Math.max(0, ((ms - start) / Math.max(1, end - start)) * bins));
  points.forEach(([, line, , ms], i) => {
    const before = points[i - 1];
    const lines = line - (before?.[1] ?? 0);
    const from = bin(before?.[3] ?? ms);
    const to = Math.max(from, bin(ms));
    const [low, high] = [Math.floor(from), Math.floor(to)];
    for (let at = low; at <= high; at++) out[at]! += lines / (high - low + 1);
  });
  return out;
}
