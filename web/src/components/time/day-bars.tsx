"use client";
import { useState } from "react";
import type { RunHistogram, RunState } from "@/api/types";
import { useOverTime } from "@/lib/clock";
import { count, percent } from "@/lib/format";
import { isFailure } from "@/lib/states";
import { useZone } from "@/lib/zone";

const HEIGHT = 60;
const GAP = 2;
/** The scale ends here or higher, so that one run on a quiet day is a small bar. */
const LEAST = 4;

const failedIn = (bucket: RunHistogram["buckets"][number]) => Object.entries(bucket).reduce((sum, [state, n]) => sum + (isFailure(state) ? n : 0), 0);
/** Failures the pipeline allows: they are no failures of the run, and are named beside the share that passed. */
const allowedIn = (bucket: RunHistogram["buckets"][number]) => bucket.allowed_failure ?? 0;
const sum = (numbers: number[]) => numbers.reduce((a, b) => a + b, 0);

/** "312 runs, 91 % passed, 4 with allowed failures". The share is of those with a verdict, and those with allowed failures are in it. */
export function dayWords({ buckets }: RunHistogram): string {
  const all = sum(buckets.flatMap((bucket) => Object.values(bucket)));
  const passed = sum(buckets.map((bucket) => bucket.passed ?? 0));
  const failed = sum(buckets.map(failedIn));
  const allowed = sum(buckets.map(allowedIn));
  return `${count(all, "run")}${passed + allowed + failed ? `, ${percent((passed + allowed) / (passed + allowed + failed))} passed` : ""}${allowed ? `, ${allowed} with allowed failures` : ""}`;
}

/** Runs by when they began. Passed ones stand on the line and failed ones hang below it, both to one scale, so that the two never need their colour. Those with allowed failures float above the passed ones. */
export function DayBars({ of }: { of: RunHistogram }) {
  const { buckets, since_ms, until_ms, bucket_ms } = of;
  const zone = useZone();
  const [over, setOver] = useState<number | null>(null);
  // What was read a while ago does not end now.
  const old = useOverTime((now) => (now - until_ms > bucket_ms ? 1 : 0));
  const up = buckets.map((bucket) => bucket.passed ?? 0);
  const down = buckets.map(failedIn);
  const above = buckets.map(allowedIn);
  const most = Math.max(...up.map((n, i) => n + above[i]!));
  const worst = Math.max(...down);
  const scale = (HEIGHT - GAP - (above.some(Boolean) ? GAP : 0)) / Math.max(LEAST, most + worst);
  const line = HEIGHT - GAP - worst * scale;
  const tall = (n: number) => (n ? Math.max(1.5, n * scale) : 0);
  const bars = (counts: number[], from: (i: number) => number, to: 1 | -1) => counts.map((n, i) => (n ? `M${i * 10 + 1} ${from(i).toFixed(1)}h8v${(to * tall(n)).toFixed(1)}h-8z` : "")).join("");
  const clockAt = (ms: number) => new Date(ms - zone * 60_000).toISOString().slice(11, 16);
  const day = (ms: number) => Math.floor((ms - zone * 60_000) / 86_400_000);
  const at = over === null ? null : buckets[over];
  return (
    <div>
      <svg
        role="img"
        aria-label={`Runs of the last day by quarter of an hour. ${dayWords(of)}.`}
        viewBox={`0 0 ${buckets.length * 10} ${HEIGHT}`}
        preserveAspectRatio="none"
        shapeRendering="crispEdges"
        className="h-16 w-full"
        onPointerMove={(event) => {
          const box = event.currentTarget.getBoundingClientRect();
          setOver(Math.min(buckets.length - 1, Math.max(0, Math.floor(((event.clientX - box.left) / box.width) * buckets.length))));
        }}
        onPointerLeave={() => setOver(null)}
      >
        {over === null ? null : <rect x={over * 10} width="10" height={HEIGHT} className="fill-accent" />}
        <path d={`M0 ${line + GAP / 2}H${buckets.length * 10}`} vectorEffect="non-scaling-stroke" className="stroke-border" />
        <path d={bars(up, () => line, -1)} className="fill-trace" />
        <path d={bars(above, (i) => line - (up[i] ? tall(up[i]!) + GAP : 0), -1)} className="fill-warn" />
        <path d={bars(down, () => line + GAP, 1)} className="fill-fail" />
      </svg>
      <p aria-hidden="true" className="mt-1 flex h-4 justify-between text-2xs text-faint">
        {at ? (
          <>
            <span>
              {clockAt(since_ms + over! * bucket_ms)} to {clockAt(since_ms + (over! + 1) * bucket_ms)}
            </span>
            <span className="text-muted-foreground">{saidOf(at)}</span>
          </>
        ) : (
          <>
            <span>
              {day(since_ms) < day(until_ms) ? "Yesterday, " : ""}
              {clockAt(since_ms)}
            </span>
            <span>{clockAt((since_ms + until_ms) / 2)}</span>
            <span>{old ? clockAt(until_ms) : "Now"}</span>
          </>
        )}
      </p>
    </div>
  );
}

function saidOf(bucket: Partial<Record<RunState, number>>): string {
  const failed = failedIn(bucket);
  const others = sum(Object.values(bucket)) - (bucket.passed ?? 0) - allowedIn(bucket) - failed;
  return [bucket.passed && `${bucket.passed} passed`, allowedIn(bucket) && `${allowedIn(bucket)} with allowed failures`, failed && `${failed} failed`, others && `${others} other`].filter(Boolean).join(", ") || "No runs";
}
