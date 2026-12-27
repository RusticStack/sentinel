import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** A part of the page under its own heading. It shares its edges with its neighbours and is never boxed. */
export function Section({ id, title, lead, aside, className, children }: { id: string; title: string; /** What there is to say about it, beside its name. */ lead?: ReactNode; aside?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className={cn("min-w-0", className)}>
      <div className="flex min-h-10 items-center gap-3 px-(--gutter)">
        <h2 id={id} className="shrink-0 font-medium">
          {title}
        </h2>
        {lead ? <p className="min-w-0 flex-1 truncate text-xs text-muted-foreground">{lead}</p> : null}
        {aside ? <div className="ml-auto flex shrink-0 items-center gap-4 text-xs text-faint">{aside}</div> : null}
      </div>
      {children}
    </section>
  );
}

/** What it is at the left, its value at the right. The value wraps and is never cut. */
export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-h-7 items-baseline justify-between gap-4 py-1 text-xs">
      <dt className="shrink-0 text-faint">{label}</dt>
      <dd className="min-w-0 text-right [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}
