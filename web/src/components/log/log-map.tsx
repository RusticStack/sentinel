"use client";
import { type PointerEvent, useMemo, useRef, useSyncExternalStore } from "react";
import { axisFor, marksOf, place } from "@/components/time/axis";
import { density, storedAt } from "@/features/logs/outline";
import type { LogStore } from "@/features/logs/store";
import { mark } from "@/lib/format";
import { cn } from "@/lib/utils";

const BINS = 200;
/** While the frame is dragged the log follows at most this often. */
const DRAG_MS = 120;

/** The whole log against time, from top to bottom: how much was written when, and the part that is on the screen. */
export function LogMap({ store, since, errors, matches }: { store: LogStore; since: number; errors: number[]; matches: number[] }) {
  useSyncExternalStore(store.subscribe, store.version, store.version);
  const { points } = store;
  const last = Math.max(since + 1000, points.at(-1)?.[3] ?? 0);
  // Of a log that grows it takes some room ahead, so that it is not drawn on another scale with every line.
  const { axis, step } = axisFor([store.complete ? last - since : (last - since) * 1.15], { ticks: 6 });
  const length = store.complete ? (last - since) * 1.02 : axis;
  const path = useMemo(() => {
    const parts = density(points, BINS, since, since + length);
    const most = Math.max(1, ...parts);
    // By its root, so that a flood of lines leaves the rest visible.
    return parts.map((lines, i) => (lines ? `M0 ${i}h${Math.max(2, 60 * Math.sqrt(lines / most)).toFixed(1)}v1H0z` : "")).join("");
  }, [points, since, length]);
  const dragged = useRef(0);
  const box = useRef<HTMLDivElement>(null);

  const yOf = (seq: number) => {
    const at = storedAt(points, seq);
    return at === null ? null : place(at - since, length);
  };
  function to(event: PointerEvent) {
    const { top, height } = box.current!.getBoundingClientRect();
    void store.toTime(since + Math.min(1, Math.max(0, (event.clientY - top) / height)) * length);
  }
  if (!points.length) return <div aria-hidden="true" className={BOX} />;
  return (
    <div
      aria-hidden="true"
      className={BOX}
      onPointerDown={(event) => {
        event.currentTarget.setPointerCapture(event.pointerId);
        dragged.current = event.timeStamp;
        to(event);
      }}
      onPointerMove={(event) => {
        if (!event.currentTarget.hasPointerCapture(event.pointerId) || event.timeStamp - dragged.current < DRAG_MS) return;
        dragged.current = event.timeStamp;
        to(event);
      }}
      onPointerUp={(event) => event.timeStamp - dragged.current > 20 && to(event)}
    >
      <div ref={box} className="absolute inset-x-0 inset-y-2">
        {marksOf({ axis: length, step }).map((ms) => (
          <span key={ms} className="absolute inset-x-0 border-t text-[0.6875rem] leading-4 text-faint" style={{ top: place(ms, length) }}>
            <span className="absolute top-0 left-1.5">{mark(ms)}</span>
          </span>
        ))}
        <svg viewBox={`0 0 60 ${BINS}`} preserveAspectRatio="none" shapeRendering="crispEdges" className="absolute inset-y-0 right-2 left-10 h-full w-[calc(100%-3rem)]">
          <path d={path} className="fill-trace" />
        </svg>
        <Ticks at={matches} yOf={yOf} className="bg-warn" />
        <Ticks at={errors} yOf={yOf} className="bg-fail" />
        <Frame store={store} yOf={(seq) => storedAt(points, seq)} since={since} length={length} />
      </div>
    </div>
  );
}

const BOX = "relative w-25 shrink-0 cursor-pointer touch-none overflow-clip border-l bg-well select-none max-md:hidden";

function Ticks({ at, yOf, className }: { at: number[]; yOf: (seq: number) => string | null; className: string }) {
  const places = new Set(at.flatMap((seq) => yOf(seq) ?? []));
  return [...places].map((top) => <span key={top} className={cn("absolute right-0 left-10 h-0.5 -translate-y-px", className)} style={{ top }} />);
}

/** What is on the screen. It alone is drawn again while the log is scrolled. */
function Frame({ store, yOf, since, length }: { store: LogStore; yOf: (seq: number) => number | null; since: number; length: number }) {
  useSyncExternalStore(store.onMove, store.topNow, store.topNow);
  const { from, to } = store.seen();
  if (!from || !to) return null;
  const top = place((yOf(from.seq) ?? since) - since, length);
  const end = place((yOf(to.seq) ?? since) - since, length);
  return <span className="absolute inset-x-0.5 min-h-3 -translate-y-1.5 rounded-sm border border-muted-foreground bg-foreground/6" style={{ top, height: `calc(${end} - ${top} + 0.5rem)` }} />;
}
