import type { Outcome, RepositorySummary } from "@/api/types";
import { cn } from "@/lib/utils";
import { isFailure } from "@/lib/states";

const HEIGHT = 28;
const SLOTS = 60;
/** How thick the cap of an allowed failure is, and the gap under it. */
const CAP = 3;
/** Below the line: what makes a failure stand out without its colour. */
const FOOT = 3;

/**
 * The newest results of a row, oldest first and the newest at the right end. Height is length, to the scale of the row
 * itself, so that a slow stretch shows as a step. A failed one stands on a foot, one that the pipeline allows has a cap that floats, and one that was canceled is dim.
 */
export function Stems({ results, className }: { results: RepositorySummary["results"]; className?: string }) {
  const known = results.flatMap(([, ms]) => (ms === null ? [] : [ms])).sort((a, b) => a - b);
  // One that took ten times as long does not press the others flat.
  const most = (known[Math.floor(known.length * 0.95)] ?? 1) * 1.1;
  const failed = results.filter(([state]) => isFailure(state)).length;
  const allowed = results.filter(([state]) => state === "allowed_failure").length;
  const paths = { passed: "", failed: "", allowed: "", other: "" };
  results.slice(-SLOTS).forEach(([state, ms], i, shown) => {
    const x = (SLOTS - shown.length + i) * 10;
    const tall = HEIGHT - FOOT;
    const height = ms === null ? 3 : Math.max(3, Math.min(1, ms / most) * tall);
    const bad = isFailure(state);
    if (state === "allowed_failure") {
      const top = tall - Math.max(height, 3 * CAP);
      paths.allowed += `M${x + 1} ${top.toFixed(1)}h7v${CAP}h-7z`;
      paths.passed += `M${x + 1} ${tall}h7V${(top + 2 * CAP).toFixed(1)}h-7z`;
      return;
    }
    paths[bad ? "failed" : state === "passed" ? "passed" : "other"] += `M${x + 1} ${bad ? HEIGHT : tall}h7V${(tall - height).toFixed(1)}h-7z`;
  });
  return (
    <svg role="img" aria-label={results.length ? `${failed} of the last ${results.length} runs failed${allowed ? `, ${allowed} with allowed failures` : ""}` : "No finished run yet"} viewBox={`0 0 ${SLOTS * 10} ${HEIGHT}`} preserveAspectRatio="none" shapeRendering="crispEdges" className={cn("h-7 w-full", className)}>
      <path d={paths.passed} className="fill-trace" />
      <path d={paths.other} className="fill-trace-dim" />
      <path d={paths.allowed} className="fill-warn" />
      <path d={paths.failed} className="fill-fail" />
    </svg>
  );
}

/** The share of the runs with a verdict that did not fail, or null without one. An allowed failure is not a failure, as in the controller's days. */
export function passedOf(results: [state: Outcome, ms: number | null][]): number | null {
  const passed = results.filter(([state]) => state === "passed" || state === "allowed_failure").length;
  const all = passed + results.filter(([state]) => isFailure(state)).length;
  return all ? passed / all : null;
}

const DAY = 86_400_000;

/** One median a day as a step line, the newest day heavier. A day without one is a gap. */
export function StepLine({ days, slower, className }: { days: RepositorySummary["days"]; slower?: boolean; className?: string }) {
  const known = days.filter((day) => day.median_ms !== null);
  if (known.length < 2) return <span aria-hidden="true" className={className} />;
  const values = known.map((day) => day.median_ms!);
  const [low, high] = [Math.min(...values), Math.max(...values)];
  // A tenth more or less is no mountain.
  const span = Math.max(high - low, high * 0.25);
  const y = (ms: number) => (12 - ((ms - (high + low) / 2) / span) * 18).toFixed(1);
  const from = days[0]!.day_ms;
  const width = 100 / Math.max(14, (days.at(-1)!.day_ms - from) / DAY + 1);
  const x = (day_ms: number) => +(((day_ms - from) / DAY) * width).toFixed(2);
  const path = known.map(({ day_ms, median_ms }, i) => `${i && known[i - 1]!.day_ms === day_ms - DAY ? `V${y(median_ms!)}` : `M${x(day_ms)} ${y(median_ms!)}`}H${+(x(day_ms) + width).toFixed(2)}`).join("");
  const last = known.at(-1)!;
  return (
    <svg aria-hidden="true" viewBox="0 0 100 24" preserveAspectRatio="none" fill="none" className={cn("h-6 w-full overflow-visible", className)}>
      <path d={path} strokeWidth="1.25" vectorEffect="non-scaling-stroke" className={slower ? "stroke-warn" : "stroke-trace"} />
      <path d={`M${x(last.day_ms)} ${y(last.median_ms!)}h${width.toFixed(2)}`} strokeWidth="2.5" vectorEffect="non-scaling-stroke" className={slower ? "stroke-warn" : "stroke-foreground"} />
    </svg>
  );
}
