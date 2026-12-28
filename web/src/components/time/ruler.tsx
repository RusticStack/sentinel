import { mark } from "@/lib/format";
import { cn } from "@/lib/utils";
import { type Axis, marksOf, place } from "./axis";

/** The head of an axis. Every label stands to the right of its mark, as on a steel rule. */
export function Ruler({ axis, step, className }: Axis & { className?: string }) {
  const marks = marksOf({ axis, step });
  return (
    <div aria-hidden="true" className={cn("relative h-full overflow-hidden border-r border-line-strong text-2xs text-faint", className)}>
      {marks.map((at, i) => (
        <span key={at} className="absolute inset-y-0 flex items-center border-l border-line-strong pl-1 whitespace-nowrap" style={{ left: place(at, axis) }}>
          {/* On a narrow axis every other label. */}
          <span className={i % 2 ? "@max-md:hidden" : ""}>{mark(at)}</span>
        </span>
      ))}
    </div>
  );
}

/** The marks of the head carried down behind the rows. */
export function AxisGrid({ axis, step, className }: Axis & { className?: string }) {
  return (
    <div aria-hidden="true" className={cn("pointer-events-none absolute inset-0 border-r border-border", className)}>
      {marksOf({ axis, step }).map((at) => (
        <span key={at} className="absolute inset-y-0 w-px bg-border" style={{ left: place(at, axis) }} />
      ))}
    </div>
  );
}
