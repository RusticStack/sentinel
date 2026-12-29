import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** A part of a page under its own heading, 40 px and a hairline. Never a box: what is in it reaches the panel's edges. */
export function Section({ title, aside, id, className, children }: { title: string; /** At the right: a count, a link, when it was saved. */ aside?: ReactNode; id?: string; className?: string; children: ReactNode }) {
  const heading = id ?? title.toLowerCase().replaceAll(/[^a-z0-9]+/g, "-");
  return (
    <section aria-labelledby={heading} className={cn("not-first:border-t", className)}>
      <div className="flex min-h-10 flex-wrap items-center justify-between gap-x-4 px-(--gutter) py-1">
        <h2 id={heading} className="min-w-0 truncate text-sm font-medium">
          {title}
        </h2>
        {aside ? <div className="min-w-0 text-xs text-muted-foreground">{aside}</div> : null}
      </div>
      {children}
    </section>
  );
}

/** Label and value on one line, for a rail or a section. */
export const Facts = ({ className, children }: { className?: string; children: ReactNode }) => <dl className={cn("flex flex-col gap-2 px-(--gutter) pb-4", className)}>{children}</dl>;

/** The value may wrap; it is never cut. */
export function Fact({ label, mono, children }: { label: string; mono?: boolean; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-6">
      <dt className="shrink-0 text-muted-foreground">{label}</dt>
      <dd className={cn("min-w-0 text-right break-words", mono && "font-mono text-xs")}>{children}</dd>
    </div>
  );
}
