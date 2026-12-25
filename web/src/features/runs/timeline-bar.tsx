import { toneOf } from "@/lib/states";
import { TONE_TEXT } from "@/ui/state";
import type { Segment } from "./timeline";

const TALL = 16;
/** Waiting is a line, getting ready and finishing up are half a bar, running is a whole one. */
const HEIGHT = { waiting: 2, preparing: 6, running: TALL, finishing: 6 };

/** Sizes are SVG attributes in percent, so the bar needs no measuring and no style attribute. */
export function TimelineBar({ parts, state, window }: { parts: Segment[]; state: string; window: { from: number; to: number } }) {
  const length = window.to - window.from;
  const x = (at: number) => Math.min(100, Math.max(0, (100 * (at - window.from)) / length));
  return (
    <svg className="block h-4 w-full rounded-control bg-surface" aria-hidden="true" suppressHydrationWarning>
      {parts.map(({ phase, from, to }) => {
        const left = Math.min(x(from), 99.4);
        return (
          <rect
            key={phase}
            x={`${left.toFixed(2)}%`}
            // Too short to see would read as "did not happen".
            width={`${Math.max(0.6, x(to) - left).toFixed(2)}%`}
            y={(TALL - HEIGHT[phase]) / 2}
            height={HEIGHT[phase]}
            fill="currentColor"
            className={phase === "running" ? TONE_TEXT[toneOf(state)] : "text-idle"}
            suppressHydrationWarning
          />
        );
      })}
    </svg>
  );
}
