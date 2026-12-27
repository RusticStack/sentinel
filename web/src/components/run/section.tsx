import type { ReactNode, Ref } from "react";
import { cn } from "@/lib/utils";

/** A part of the page under its own heading. It shares its edges with its neighbours and is never boxed. */
export function Section({ ref, id, title, lead, legend, aside, className, children }: { ref?: Ref<HTMLElement>; id: string; title: string; /** What there is to say about it, beside its name. */ lead?: ReactNode; /** Gives way to the lead where both do not fit. */ legend?: ReactNode; aside?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <section ref={ref} aria-labelledby={id} className={cn("min-w-0", className)}>
      <div className="flex min-h-10 flex-wrap items-center gap-x-3 overflow-clip px-(--gutter)">
        <h2 id={id} className="shrink-0 leading-10 font-medium">
          {title}
        </h2>
        {lead ? <p className="min-w-0 flex-auto text-xs text-muted-foreground max-md:order-last max-md:basis-full max-md:pb-2.5 empty:hidden md:py-2.5">{lead}</p> : null}
        {/* Without a height it adds none to a second line, where it is cut off. */}
        {legend ? <div aria-hidden="true" className="ml-auto h-0 shrink-0 self-start text-xs leading-10 text-faint max-md:hidden">{legend}</div> : null}
        {aside ? <div className="ml-auto flex h-10 shrink-0 items-center gap-4 text-xs text-faint">{aside}</div> : null}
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
