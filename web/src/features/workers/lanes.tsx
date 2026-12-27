"use client";
import type { WorkerJob, WorkerJobs } from "@/api/work";
import { place } from "@/components/time/axis";
import { Link } from "@/components/ui/link";
import { useOverTime } from "@/lib/clock";
import { clock } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { lookOf, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { BINS, type Box, boxesOf, type Past, SPAN_MS } from "./past";

/** A half hour moves by less than a pixel in this time. */
const STEP_MS = 10_000;
/** A narrower bar has no room for a name, and is drawn with the others as one shape. */
const OWN = 0.012;
const NAMED = 0.055;

/** That a job failed says nothing about the machine, and is not drawn. `broken`: it broke off through no fault of its own. */
type Kind = "over" | "live" | "broken";
const FILL: Record<Kind, string> = { over: "fill-trace-dim", live: "fill-live", broken: "fill-warn" };
const INK: Record<Kind, string> = { over: "text-foreground hover:outline-trace", live: "text-primary-foreground hover:outline-foreground", broken: "text-primary-foreground hover:outline-foreground" };

function kindOf({ state, to_ms }: WorkerJob): Kind {
  if (to_ms === null) return "live";
  return state !== null && lookOf(state) === "infra" ? "broken" : "over";
}

/** What each core of a machine did, over the last half hour up to now. Every bar is a job, as high as the cores it held. */
export function CoreLanes({ ran, cores, at, tall }: { ran: WorkerJobs; cores: number; /** When the server read it. */ at: number; /** On the page of the machine. */ tall?: boolean }) {
  const now = useOverTime((time) => Math.floor(time / STEP_MS) * STEP_MS, true, at) + STEP_MS;
  const boxes = boxesOf(ran.jobs, now);
  // A limit that was lowered leaves jobs on more cores than there are now.
  const rows = Math.max(1, cores, ...boxes.map(({ top, cores: own }) => top + own));
  const height = Math.round(Math.min(tall ? 240 : 120, Math.max(tall ? 48 : 20, rows * (tall ? 10 : 5))));
  const every = [1, 2, 4, 8, 16, 32, 64].find((each) => rows / each <= 8) ?? 128;
  const shapes: Record<Kind, string> = { over: "", live: "", broken: "" };
  for (const { job, from, to, top, cores: own } of boxes) {
    shapes[kindOf(job)] += `M${(from * 1000).toFixed(1)} ${top.toFixed(2)}H${Math.max(from * 1000 + 1.5, to * 1000).toFixed(1)}v${own.toFixed(2)}H${(from * 1000).toFixed(1)}Z`;
  }
  return (
    <div className="relative overflow-hidden" style={{ height }} suppressHydrationWarning>
      <svg aria-hidden="true" viewBox={`0 0 1000 ${rows}`} preserveAspectRatio="none" className="absolute inset-0 size-full">
        <path d={Array.from({ length: Math.ceil(rows / every) + 1 }, (_, i) => `M0 ${Math.min(rows, i * every)}H1000`).join("")} className="stroke-border" vectorEffect="non-scaling-stroke" />
        {(Object.keys(shapes) as Kind[]).map((kind) =>
          shapes[kind] ? <path key={kind} d={shapes[kind]} vectorEffect="non-scaling-stroke" strokeWidth="1.5" className={cn(FILL[kind], "stroke-background")} suppressHydrationWarning /> : null,
        )}
      </svg>
      {boxes.map((box) => (box.to - box.from >= OWN ? <Bar key={box.job.attempt} of={box} now={now} rows={rows} height={height} /> : null))}
    </div>
  );
}

function Bar({ of: { job, from, to, top, cores }, now, rows, height }: { of: Box; now: number; rows: number; height: number }) {
  const said = `${job.repository.name} ${job.name}`;
  const took = clock((job.to_ms ?? now) - job.from_ms);
  return (
    <Link
      href={runHref(job.run)}
      tabIndex={-1}
      aria-hidden="true"
      title={`${said}: ${job.state === null ? "has run again since" : stateLabel(job.state).toLowerCase()}, ${took}, ${job.cpu_millis / 1000} ${job.cpu_millis === 1000 ? "core" : "cores"}`}
      style={{ left: place(from, 1), width: place(to - from, 1), top: place(top, rows), height: place(cores, rows) }}
      className={cn("absolute flex overflow-hidden rounded-[1px] -outline-offset-1 hover:outline", INK[kindOf(job)])}
      suppressHydrationWarning
    >
      {to - from >= NAMED && (cores / rows) * height >= 14 ? <span className="truncate px-1 text-2xs leading-4 font-medium max-md:hidden">{said}</span> : null}
    </Link>
  );
}

/** Under lanes: from where to where they go. */
export const LaneScale = () => (
  <div aria-hidden="true" className="flex justify-between pt-1 text-2xs text-faint">
    {[30, 20, 10].map((ago) => (
      <span key={ago} className="w-0 whitespace-nowrap">
        {ago === 30 ? "30 min ago" : ago}
      </span>
    ))}
    <span>now</span>
  </div>
);

/** The same half hour in a cell: how many cores were busy in each minute. */
export function Bars({ past, cores, read }: { past: Past; cores: number; /** When `past` was read. */ read: number }) {
  // What was read stays right and only moves on to the left.
  const gone = useOverTime((time) => Math.min(BINS, Math.max(0, Math.floor((time - read) / (SPAN_MS / BINS)))), true, read);
  const most = Math.max(1, cores, ...past.busy);
  const path = past.busy
    .slice(gone)
    .map((busy, i) => (busy ? `M${i} 20h.8v-${Math.max(1.5, (busy / most) * 20).toFixed(1)}h-.8Z` : ""))
    .join("");
  return (
    <svg aria-hidden="true" viewBox={`0 0 ${BINS} 20`} preserveAspectRatio="none" className="h-5 w-full border-b border-trace-dim max-md:hidden" suppressHydrationWarning>
      <path d={path} className="fill-trace" suppressHydrationWarning />
    </svg>
  );
}
