import type { RunSummary } from "@/api/types";
import { axisFor, marksOf, place } from "@/components/time/axis";
import { duration, mark } from "@/lib/format";
import { isFailure } from "@/lib/states";
import { cn } from "@/lib/utils";
import { medianOf, type Point, type Turn } from "./measure";
import { differs } from "../runs/compare";
import { dateOf } from "./words";

const TALL = 100;
/** Times the median. */
const CUT = 4;

/** One bar for each run, the oldest first, all to one scale. `turn` draws the length before and since. `label` says what the picture shows. */
export function RunBars({ points, turn, label, warnOver }: { points: Point[]; turn?: Turn | null; label: string; /** Milliseconds from which a bar stands out. */ warnOver?: number }) {
  if (points.length < 2) return null;
  // A run that waited an hour must not press all others flat: a bar that is cut has a gap near its top.
  const most = warnOver === undefined ? CUT * medianOf(points.map(({ ms }) => ms))! : Infinity;
  const scale = axisFor(points.map(({ ms }) => Math.min(ms, most)), { cover: 1, ticks: 3 });
  const height = (ms: number) => Math.max(0.8, Math.min(1, ms / scale.axis) * TALL);
  const paths = { plain: "", over: "" };
  let cut = "";
  points.forEach(({ ms }, i) => {
    paths[warnOver !== undefined && ms > warnOver ? "over" : "plain"] += `M${i * 10 + 1} ${TALL}h8V${(TALL - height(ms)).toFixed(1)}h-8z`;
    if (ms > scale.axis) cut += `M${i * 10} 10h10v4h-10z`;
  });
  const wide = points.length * 10;
  return (
    <figure className="px-(--gutter) pt-3 pb-4">
      <div className="relative h-32 pr-12 max-md:h-24">
        {marksOf(scale).slice(1).concat(scale.axis).map((at) => (
          <span key={at} aria-hidden="true" className="absolute inset-x-0 border-t border-dashed border-border text-right text-2xs text-faint" style={{ bottom: place(at, scale.axis) }}>
            {mark(at)}
          </span>
        ))}
        <svg role="img" aria-label={label} viewBox={`0 0 ${wide} ${TALL}`} preserveAspectRatio="none" shapeRendering="crispEdges" className="relative size-full">
          <path d={paths.plain} className="fill-trace" />
          <path d={paths.over} className="fill-warn" />
          {cut ? <path d={cut} className="fill-background" /> : null}
          {turn ? (
            <g fill="none" strokeWidth="2" className={turn.by > 0 ? "stroke-warn" : "stroke-pass"}>
              <path d={`M0 ${(TALL - height(turn.before)).toFixed(1)}H${turn.index * 10}`} vectorEffect="non-scaling-stroke" className="stroke-foreground" />
              <path d={`M${turn.index * 10} ${(TALL - height(turn.after)).toFixed(1)}H${wide}`} vectorEffect="non-scaling-stroke" />
            </g>
          ) : null}
        </svg>
      </div>
      <figcaption aria-hidden="true" className="mt-1 flex flex-wrap justify-between border-t pt-1 pr-12 text-2xs text-faint">
        <span>{dateOf(points[0]!.run.created_ms)}</span>
        {turn ? <span className="text-muted-foreground max-sm:order-last max-sm:w-full">{`${duration(turn.before)} until ${dateOf(turn.at.run.created_ms)}, then ${duration(turn.after)}${cut ? "; the longest bars are cut" : ""}`}</span> : <span>{cut ? "One bar is one run, the longest are cut" : "One bar is one run"}</span>}
        <span>{dateOf(points.at(-1)!.run.created_ms)}</span>
      </figcaption>
    </figure>
  );
}

/** Which of the runs these were, on the same line for every row: a row of ticks on the right is new, one all along is old. */
export function Strip({ all, own }: { all: RunSummary[]; own: RunSummary[] }) {
  const mine = new Set(own);
  const ticks = all.map((run, i) => (mine.has(run) ? `M${i * 10} 0h${Math.max(8, all.length / 6)}v16h-${Math.max(8, all.length / 6)}z` : "")).join("");
  return (
    <svg aria-hidden="true" viewBox={`0 0 ${all.length * 10} 16`} preserveAspectRatio="none" shapeRendering="crispEdges" className="h-4 w-full">
      <path d={`M0 7.5h${all.length * 10}v1H0z`} className="fill-border" />
      <path d={ticks} className={own.some(({ state }) => isFailure(state)) ? "fill-fail" : "fill-trace"} />
    </svg>
  );
}

/** One phase twice on the scale of its column: how long it was, and under it how long it is. */
export const TwoBars = ({ before, after, axis }: { before: number | null; after: number | null; axis: number }) => (
  <span aria-hidden="true" className="flex flex-col gap-0.5 py-1">
    <span className="h-2 bg-trace-dim" style={{ width: before === null ? 0 : place(before, axis) }} />
    <span className={cn("h-2", before !== null && after !== null && after > before && differs(after, before) !== null ? "bg-warn" : "bg-trace")} style={{ width: after === null ? 0 : place(after, axis) }} />
  </span>
);

/** A length on the scale of its column: first the part before the work, and at its end how far 19 of 20 go. */
export function LengthBar({ ready, whole, within, axis, slower }: { ready: number | null; whole: number; within: number; axis: number; slower?: boolean }) {
  return (
    <span aria-hidden="true" className="relative block h-3">
      <span className="absolute inset-y-[5px] left-0 bg-trace-dim" style={{ width: place(within, axis) }} />
      <span className={cn("absolute inset-y-0 left-0", slower ? "bg-warn" : "bg-trace")} style={{ width: place(whole, axis) }} />
      {ready ? <span className="absolute inset-y-0 left-0 bg-trace-dim" style={{ width: place(Math.min(ready, whole), axis) }} /> : null}
    </span>
  );
}
