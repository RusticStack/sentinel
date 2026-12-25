import type { ReactNode } from "react";

/** One subject of a settings page: what it is about on the left, what to do about it on the right. */
export function Section({ id, title, lead, children }: { id: string; title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="grid gap-x-12 gap-y-4 border-t border-line py-7 lg:grid-cols-[18rem_minmax(0,1fr)]">
      <div>
        <h2 id={id} className="text-lead">
          {title}
        </h2>
        {lead ? <p className="mt-1 max-w-prose text-small text-quiet">{lead}</p> : null}
      </div>
      <div className="max-w-xl min-w-0 space-y-4">{children}</div>
    </section>
  );
}
