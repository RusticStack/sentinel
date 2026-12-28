"use client";
import { useState } from "react";
import type { Storage } from "@/api/administration";
import { bytes } from "@/lib/format";

const HEIGHT = 64;
const DATE = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const day = (ms: number) => DATE.format(ms);

/** What was stored on each of the last days, oldest first. The list under it has the same numbers for everybody who cannot use the bars. */
export function Trend({ days }: { days: Storage["trend"] }) {
  const [over, setOver] = useState<number | null>(null);
  if (days.length < 2) return <p className="px-(--gutter) pb-4 text-muted-foreground">{days.length ? "One day is recorded so far. Changes show from the second." : "Nothing is recorded yet. The size is noted once a day."}</p>;
  const oldest = [...days].reverse();
  const most = Math.max(...oldest.map(({ stored_bytes }) => stored_bytes), 1);
  const [first, last] = [oldest[0]!, oldest.at(-1)!];
  const grown = last.stored_bytes - first.stored_bytes;
  const at = over === null ? null : oldest[over];
  return (
    <div className="px-(--gutter) pb-4">
      <p>{Math.abs(grown) < most / 100 ? `About the same as on ${day(first.taken_ms)}.` : `${bytes(Math.abs(grown))} ${grown > 0 ? "more" : "less"} than on ${day(first.taken_ms)}.`}</p>
      <svg
        aria-hidden="true"
        viewBox={`0 0 ${oldest.length * 10} ${HEIGHT}`}
        preserveAspectRatio="none"
        shapeRendering="crispEdges"
        className="mt-3 h-16 w-full"
        onPointerMove={(event) => {
          const box = event.currentTarget.getBoundingClientRect();
          setOver(Math.min(oldest.length - 1, Math.max(0, Math.floor(((event.clientX - box.left) / box.width) * oldest.length))));
        }}
        onPointerLeave={() => setOver(null)}
      >
        {over === null ? null : <rect x={over * 10} width="10" height={HEIGHT} className="fill-accent" />}
        <path d={oldest.map(({ stored_bytes }, i) => `M${i * 10 + 1} ${HEIGHT}h8v${(-Math.max(1, (HEIGHT * stored_bytes) / most)).toFixed(1)}h-8z`).join("")} className="fill-trace" />
      </svg>
      <p aria-hidden="true" className="mt-1 flex h-4 justify-between text-2xs text-faint">
        {at ? (
          <>
            <span>{day(at.taken_ms)}</span>
            <span className="text-muted-foreground">{bytes(at.stored_bytes)}</span>
          </>
        ) : (
          <>
            <span>{day(first.taken_ms)}</span>
            <span>{day(last.taken_ms)}</span>
          </>
        )}
      </p>
      <ul className="sr-only" aria-label="Stored by day, newest first">
        {days.map(({ day: number, taken_ms, stored_bytes }) => (
          <li key={number}>
            {day(taken_ms)}: {bytes(stored_bytes)}
          </li>
        ))}
      </ul>
    </div>
  );
}
