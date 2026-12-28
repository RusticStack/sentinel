/** The scale that lengths of time are drawn on. Milliseconds everywhere. */

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const STEPS = [SECOND, 2 * SECOND, 5 * SECOND, 10 * SECOND, 15 * SECOND, 30 * SECOND, MINUTE, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE, 60 * MINUTE, 120 * MINUTE];

export interface Axis {
  /** The length of the whole axis. */
  axis: number;
  /** From one mark to the next. */
  step: number;
}

/**
 * An axis that holds `lengths`, with at most `ticks` steps of a round length. `cover: 0.9` lets the longest tenth run
 * past its end, so that one run of an hour does not press the others in its list flat.
 */
export function axisFor(lengths: number[], { cover = 1, ticks = 8 }: { cover?: number; ticks?: number } = {}): Axis {
  const known = lengths.filter((length) => length > 0).sort((a, b) => a - b);
  const longest = (known[Math.max(0, Math.ceil(known.length * cover) - 1)] ?? MINUTE) * 1.02;
  // Past the last round step, whole multiples of it.
  const last = STEPS.at(-1)!;
  const step = STEPS.find((each) => longest / each <= ticks) ?? Math.ceil(longest / ticks / last) * last;
  return { axis: Math.ceil(longest / step) * step, step };
}

/** Where the marks stand, the first at zero and none at the end. */
export const marksOf = ({ axis, step }: Axis) => Array.from({ length: Math.ceil(axis / step) }, (_, i) => i * step);

/** A place on the axis for a style, kept on it. */
export const place = (at: number, axis: number) => `${+(Math.min(1, Math.max(0, at / axis)) * 100).toFixed(3)}%`;
