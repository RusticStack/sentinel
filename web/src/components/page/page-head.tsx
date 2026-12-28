import type { ReactNode } from "react";

/** The page's heading, and under it what is the case. */
export function PageHead({ title, facts, actions }: { title: ReactNode; facts?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3 px-(--gutter) pt-5 pb-4">
      <div className="min-w-0">
        <h1 tabIndex={-1} className="text-xl break-words">{title}</h1>
        {facts ? <div className="mt-1 min-h-5 max-w-[72ch] text-muted-foreground">{facts}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
