import { now } from "@/lib/now";
import { cn } from "@/lib/utils";
import { place } from "./axis";
import { busyAtOnce, type Lane, outline, WAIT_MS } from "./lanes";
import { isBad } from "./rows";
import { RunningBar } from "./running-bar";

const MOST_LANES = 8;
const BINS = 96;
const SIZES = { sm: { bar: 2, gap: 1, tall: 16 }, md: { bar: 3, gap: 2, tall: 24 } };

const isOpen = (lane: Lane) => lane.start !== null && lane.end === null && (lane.look === "running" || lane.look === "preparing");

/**
 * A run as a shape in time: a lane for each job up to eight, above that how many ran at once. Every shape in a list
 * has the same `axis`. The tick is how long the run usually takes. It says nothing by itself: the row has the words.
 */
export function RunShape({ lanes, axis, usual, since, size = "md", className }: { lanes: Lane[]; axis: number; usual: number | null; /** Of a run that goes on: when it was put to work, in milliseconds since 1970. */ since?: number | null; size?: "sm" | "md"; className?: string }) {
  const { bar, gap, tall } = SIZES[size];
  // One that was skipped has no place in time.
  const drawn = lanes.filter((lane) => lane.start !== null || (since && lane.ready !== null));
  const many = drawn.length > MOST_LANES;
  const height = many ? tall : Math.max(1, drawn.length * (bar + gap) - gap);
  const elapsed = since ? now() - since : Math.max(0, ...drawn.map((lane) => lane.end ?? 0));
  const over = elapsed > axis;
  return (
    <span aria-hidden="true" className={cn("relative block w-full", className)} style={{ height }} suppressHydrationWarning>
      {usual !== null && usual <= axis ? <span className="absolute -inset-y-1 w-px bg-line-strong" style={{ left: place(usual, axis) }} /> : null}
      {drawn.length === 0 ? <span className="dotted-line absolute inset-0" /> : many ? <Silhouette lanes={drawn} axis={axis} since={since} /> : <Lanes lanes={drawn} axis={axis} until={elapsed} bar={bar} gap={gap} height={height} least={axis / (size === "sm" ? 64 : 180)} />}
      {since && !many
        ? drawn.map((lane, i) =>
            isOpen(lane) && lane.start! < axis ? (
              <span key={lane.name} className="absolute right-0 overflow-hidden" style={{ left: place(lane.start!, axis), top: i * (bar + gap), height: bar }}>
                <RunningBar since={since + lane.start!} span={axis - lane.start!} />
              </span>
            ) : null,
          )
        : null}
      {/* A live one passes the end at any moment, also between the server's answer and the browser's. */}
      {over || since ? <span hidden={!over} suppressHydrationWarning className="absolute -inset-y-1 right-1.5 w-[5px] -skew-x-12 border-x border-line-strong bg-background" /> : null}
    </span>
  );
}

function Lanes({ lanes, axis, until, bar, gap, height, least }: { lanes: Lane[]; axis: number; /** Where the present is. */ until: number; bar: number; gap: number; height: number; /** What a pixel is at least. */ least: number }) {
  const paths = { setup: "", work: "", bad: "", lost: "", stopped: "", waited: "" };
  lanes.forEach(({ look, ready, start, work, end }, i) => {
    const top = i * (bar + gap);
    const box = (from: number, to: number, min = 0) => {
      const x = Math.min(from, axis - least);
      const width = Math.min(axis, Math.max(to, x + min)) - x;
      return width > 0 ? `M${x} ${top}h${width}v${bar}h${-width}z` : "";
    };
    if (ready !== null && ready < axis && (start === null || start - ready > WAIT_MS)) paths.waited += `M${ready} ${top + bar / 2}H${Math.min(axis, start ?? Math.max(ready, until))}`;
    if (start === null || end === null) return;
    const from = work ?? end;
    paths.setup += box(start, from, work === null ? least : 0);
    if (work !== null) paths[look === "infra" ? "lost" : isBad(look) ? "bad" : look === "canceled" ? "stopped" : "work"] += box(from, end, least);
  });
  return (
    <svg viewBox={`0 0 ${axis} ${height}`} preserveAspectRatio="none" shapeRendering="crispEdges" className="absolute inset-0 size-full" suppressHydrationWarning>
      <path d={paths.setup} className="fill-trace-dim" />
      <path d={paths.work} className="fill-trace" />
      <path d={paths.stopped} className="fill-trace opacity-50" />
      <path d={paths.bad} className="fill-fail" />
      <path d={paths.lost} className="fill-warn" />
      <path d={paths.waited} suppressHydrationWarning className="stroke-trace" strokeDasharray="2 2" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

const LAYERS = ["fill-trace", "fill-live", "fill-warn", "fill-fail"];

/** How many lanes were busy at once, over the whole of its box. */
export function Silhouette({ lanes, axis, since }: { lanes: Lane[]; axis: number; /** While some of them go on. */ since?: number | null }) {
  const until = since ? now() - since : 0;
  const layers = busyAtOnce(lanes, axis, BINS, until, LAYERS.length, (lane) => (since && isOpen(lane) ? 1 : lane.look === "infra" ? 2 : isBad(lane.look) ? 3 : 0));
  // Each layer stands on the ones before it.
  const bases = [Array<number>(BINS).fill(0)];
  for (const layer of layers) bases.push(layer.map((n, i) => n + bases.at(-1)![i]!));
  const highest = Math.max(1, ...bases.at(-1)!);
  return (
    <svg viewBox={`0 0 ${BINS} ${highest}`} preserveAspectRatio="none" shapeRendering="crispEdges" className="absolute inset-0 size-full" suppressHydrationWarning>
      {layers.map((layer, i) => (
        <path key={LAYERS[i]} d={outline(layer, bases[i]!, highest)} className={LAYERS[i]} suppressHydrationWarning />
      ))}
    </svg>
  );
}
