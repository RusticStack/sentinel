import { clock } from "@/lib/format.ts";

/** A difference with its sign, as short as a column wants it: "+38 s", "−1:12". */
export function by(ms: number): string {
  const seconds = Math.round(Math.abs(ms) / 1000);
  return seconds ? `${ms > 0 ? "+" : "−"}${seconds < 60 ? `${seconds} s` : clock(seconds * 1000)}` : "0 s";
}
