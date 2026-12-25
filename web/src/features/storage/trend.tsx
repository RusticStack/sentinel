"use client";
// Because of its SVG: see `ui/state.tsx`.
import type { Storage } from "@/api/administration";
import { bytes } from "@/lib/format";
import { Cell, Name, Row, Table } from "@/ui/table";

const TALL = 96;
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** One bar per day, oldest first. The table under it holds the same numbers for everybody who cannot use the bars. */
export function Trend({ days }: { days: Storage["trend"] }) {
  if (days.length < 2) return <p className="text-quiet">{days.length ? "One day is recorded so far. Changes show from the second." : "Nothing is recorded yet. The controller notes the size once a day."}</p>;
  const oldest = [...days].reverse();
  const most = Math.max(...oldest.map(({ stored_bytes }) => stored_bytes), 1);
  const [first, last] = [oldest[0]!, oldest.at(-1)!];
  const each = 100 / oldest.length;
  return (
    <div className="max-w-2xl">
      <p>
        From {bytes(first.stored_bytes)} to {bytes(last.stored_bytes)} in {oldest.length} days, and never more than {bytes(most)}.
      </p>
      <svg className="mt-3 block w-full border-b border-edge" height={TALL} aria-hidden="true">
        {oldest.map(({ day: number, taken_ms, stored_bytes }, i) => {
          const height = Math.max(1, (TALL * stored_bytes) / most);
          return (
            <g key={number} className="text-idle hover:text-ink">
              <title>{`${day(taken_ms)}: ${bytes(stored_bytes)}`}</title>
              {/* The whole column answers to the pointer, not only the bar in it. */}
              <rect x={`${i * each}%`} width={`${each}%`} height={TALL} className="fill-transparent" />
              <rect x={`${(i + 0.1) * each}%`} width={`${each * 0.8}%`} y={TALL - height} height={height} rx="1.5" fill="currentColor" />
            </g>
          );
        })}
      </svg>
      <p className="mt-1 flex justify-between text-small text-quiet" aria-hidden="true">
        <span>{day(first.taken_ms)}</span>
        <span>{day(last.taken_ms)}</span>
      </p>
      <details className="mt-2">
        <summary className="min-h-6 text-small underline">Show the numbers</summary>
        <div className="mt-2 max-h-72 overflow-auto" tabIndex={0} role="region" aria-label="Stored by day">
          <Table caption="Stored by day, newest first" columns={["Day", { label: "Stored", number: true }]} tight>
            {days.map(({ day: number, taken_ms, stored_bytes }) => (
              <Row key={number}>
                <Name>
                  <span className="font-normal">{day(taken_ms)}</span>
                </Name>
                <Cell label="Stored" number>
                  {bytes(stored_bytes)}
                </Cell>
              </Row>
            ))}
          </Table>
        </div>
      </details>
    </div>
  );
}
