import type { ComparedAttempt, Phase } from "@/api/work.ts";
import { duration, NONE } from "../../lib/format.ts";

/** In the order an attempt goes through them. The parts of checkout are shown only where two attempts are compared. */
export const PHASES: { key: Phase; label: string; part?: true }[] = [
  { key: "checkout", label: "Checkout" },
  { key: "checkout_fetch", label: "Fetch", part: true },
  { key: "checkout_materialize", label: "Write files", part: true },
  { key: "image_pull", label: "Image pull" },
  { key: "container_start", label: "Start" },
  { key: "services", label: "Services" },
  { key: "steps", label: "Steps" },
  { key: "finalize", label: "Finish" },
];

/** A phase that was not measured is an em dash, never a zero. */
export const nanos = (ns: number | null | undefined) => (ns === null || ns === undefined ? NONE : duration(ns / 1e6));

/** A change with its sign in the text, so that no colour is needed to read it. */
export function changeOf(ns: number | null | undefined, base: number | null | undefined): string {
  if (ns === null || ns === undefined) return NONE;
  // Shorter than what a duration shows.
  if (Math.abs(ns) < 50_000_000) return "no change";
  const sign = ns > 0 ? "+" : "−";
  const share = base ? ` (${sign}${Math.abs(Math.round((100 * ns) / base))}%)` : "";
  return `${sign}${duration(Math.abs(ns) / 1e6)}${share}`;
}

export const timeOf = (side: ComparedAttempt, key: Phase | "total") => (key === "total" ? side.total_ns : side.timings_ns?.[key]);
