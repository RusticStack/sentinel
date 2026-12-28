/** Sizes and times as people type them. What is typed is checked and refused, never quietly brought into range. */

export const GIB = 2 ** 30;
export const DAY = 86_400_000;

export type Parsed = { ok: true; value: number } | { ok: false; error: string };

/** A stored value as a field shows it: at most three decimals of its unit. */
export const shown = (value: number, unit: number) => String(Math.round((value / unit) * 1000) / 1000);

export function amount(
  text: string,
  { unit, least, most, current, whole = false, say = (value) => shown(value, unit) }: { unit: number; least: number; most?: number; /** How a bound is told. */ say?: (value: number) => string; /** The stored value, kept to the byte when the field still shows it. */ current?: number | null; whole?: boolean },
): Parsed {
  const typed = text.trim().replace(",", ".");
  if (current !== null && current !== undefined && typed === shown(current, unit)) return { ok: true, value: current };
  if (!/^-?\d+(\.\d+)?$/.test(typed)) return { ok: false, error: `Enter a number, such as ${whole ? "80" : "20 or 0.5"}.` };
  if (whole && typed.includes(".")) return { ok: false, error: "Enter a whole number." };
  const value = Math.round(Number(typed) * unit);
  if (value < least) return { ok: false, error: `The least is ${say(least)}.` };
  if (most !== undefined && value > most) return { ok: false, error: `The most is ${say(most)}.` };
  return { ok: true, value };
}

/** Days for a retention: whole ones where they are, hours below one. */
export function days(ms: number): string {
  if (ms < DAY) return `${Math.round(ms / 3_600_000)} h`;
  const value = Math.round((ms / DAY) * 10) / 10;
  return `${value} ${value === 1 ? "day" : "days"}`;
}

export const cores = (millis: number) => `${Math.round(millis / 10) / 100} ${millis === 1000 ? "core" : "cores"}`;
