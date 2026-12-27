"use client";
import { type CSSProperties, useState } from "react";
import { now } from "@/lib/now";
import { cn } from "@/lib/utils";

/**
 * Where an animation of `span` milliseconds that began at `since` is when it first shows. Fixed from then on, because
 * the browser moves it: what the server wrote stays valid, as it counts from the first paint.
 */
function useTiming(since: number, span: number): CSSProperties {
  const timing = () => ({ since, span, style: { "--span": `${Math.max(1, Math.round(span))}ms`, "--spent": `${Math.min(0, Math.round(since - now()))}ms` } as CSSProperties });
  const [kept, keep] = useState(timing);
  if (kept.since === since && kept.span === span) return kept.style;
  const next = timing();
  keep(next);
  return next.style;
}

interface Running {
  /** When it began, in milliseconds since 1970. */
  since: number;
  /** How long the whole box is. */
  span: number;
}

/** Fills its box from the left as time passes. No script runs while it does. */
export function RunningBar({ since, span, className = "bg-live" }: Running & { className?: string }) {
  return <span aria-hidden="true" style={useTiming(since, span)} suppressHydrationWarning className={cn("time-grow absolute inset-0 block", className)} />;
}

/** The present, crossing the box beside it. */
export function NowLine({ since, span, knob = true }: Running & { knob?: boolean }) {
  return (
    <span aria-hidden="true" style={useTiming(since, span)} suppressHydrationWarning className="time-travel pointer-events-none absolute inset-0 block">
      <span className="absolute inset-y-0 left-0 block w-px bg-live" />
      {knob ? <span className="absolute top-0 -left-0.5 block size-[5px] rounded-[1px] bg-live" /> : null}
    </span>
  );
}
