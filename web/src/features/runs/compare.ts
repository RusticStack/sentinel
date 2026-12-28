import { duration } from "../../lib/format.ts";

/** A difference that somebody would notice: a tenth, and ten seconds. */
export function differs(took: number | null, usual: number | null): number | null {
  if (took === null || usual === null) return null;
  const by = took - usual;
  return Math.abs(by) >= 10_000 && Math.abs(by) >= usual / 10 ? by : null;
}

/** How much longer than usual, or null. */
export function overUsual(took: number | null, usual: number | null): number | null {
  const by = differs(took, usual);
  return by !== null && by > 0 ? by : null;
}

/** "34 s longer than usual". Null where there is nothing to compare with. */
export function compared(took: number | null, usual: number | null): string | null {
  if (took === null || usual === null) return null;
  const by = differs(took, usual);
  return by === null ? "as usual" : `${duration(Math.abs(by))} ${by > 0 ? "longer" : "shorter"} than usual`;
}
