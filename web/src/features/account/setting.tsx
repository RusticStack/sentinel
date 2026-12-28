import { type ReactNode, useId } from "react";

/** One thing about the account: what it is on the left, how it stands and what to do about it on the right. */
export function Setting({ id, title, lead, children }: { /** Where a link from elsewhere leads. */ id?: string; title: string; lead?: ReactNode; children: ReactNode }) {
  const heading = useId();
  return (
    <section id={id} aria-labelledby={heading} className="grid gap-x-8 gap-y-2 border-t px-(--gutter) py-4 md:grid-cols-[260px_minmax(0,1fr)]">
      <div className="min-w-0 md:pt-1.5">
        <h2 id={heading} className="text-sm font-medium">
          {title}
        </h2>
        {lead ? <p className="mt-0.5 text-xs text-muted-foreground">{lead}</p> : null}
      </div>
      <div className="flex min-w-0 flex-col gap-3">{children}</div>
    </section>
  );
}

/** How it stands, and beside it the button that changes it. */
export const Standing = ({ action, children }: { action?: ReactNode; children: ReactNode }) => (
  <div className="flex min-h-8 items-start justify-between gap-x-6 gap-y-2 max-sm:flex-wrap">
    <div className="max-w-[72ch] min-w-0 break-words sm:pt-1">{children}</div>
    {action}
  </div>
);

/** The width of a form that opens under it. */
export const FORM = "flex max-w-96 flex-col gap-4 pb-1";
