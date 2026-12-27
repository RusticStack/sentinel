import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const SPLITS = {
  /** The overview, whose rail grows on wide screens. */
  dashboard: "xl:grid-cols-[minmax(0,1fr)_340px] 2xl:grid-cols-[minmax(0,1fr)_440px]",
  /** A run, a worker, a repository; a settings form with its facts. */
  detail: "xl:grid-cols-[minmax(0,1fr)_320px]",
};

/** The page's content with its facts at the right, and under it in columns where there is no room beside. */
export function WithRail({ layout = "detail", rail, children }: { layout?: keyof typeof SPLITS; rail: ReactNode; children: ReactNode }) {
  return (
    <div className={cn("grid border-t xl:flex-1", SPLITS[layout])}>
      <div className="min-w-0">{children}</div>
      <aside className="grid min-w-0 content-start border-t max-xl:md:grid-cols-2 max-xl:md:*:border-t-0! max-xl:md:*:even:border-l xl:border-t-0 xl:border-l">{rail}</aside>
    </div>
  );
}

/** A list whose selected row is shown beside it. Below 1280 px there is no panel, and a row opens its page. */
export function WithPanel({ panel, children }: { panel: ReactNode; children: ReactNode }) {
  return (
    <div className="grid xl:grid-cols-[minmax(0,1fr)_368px]">
      <div className="min-w-0">{children}</div>
      <aside className="hidden border-t border-l xl:block">
        <div className="sticky top-(--sticky-top) max-h-[calc(100dvh-var(--sticky-top)-0.5rem)] overflow-y-auto">{panel}</div>
      </aside>
    </div>
  );
}

/** One question after the other. `steps` are the names of all of them; the finished ones lead back. */
export function Wizard({ steps, at, onBack, title, lead, children }: { steps: string[]; at: number; onBack?: (step: number) => void; title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <div className="max-w-140 px-(--gutter) pt-5 pb-10">
      <div className="flex flex-wrap items-center gap-x-4 text-xs text-muted-foreground">
        <p>
          {at + 1} of {steps.length}, <span className="text-foreground">{steps[at]}</span>
        </p>
        {onBack && at > 0 ? (
          <ol className="flex flex-wrap gap-x-4" aria-label="Finished steps">
            {steps.slice(0, at).map((step, i) => (
              <li key={step}>
                <button type="button" className="min-h-6 underline decoration-line-strong hover:text-foreground hover:decoration-current" onClick={() => onBack(i)}>
                  {step}
                </button>
              </li>
            ))}
          </ol>
        ) : null}
      </div>
      <div aria-hidden="true" className="mt-2 grid auto-cols-fr grid-flow-col gap-1">
        {steps.map((step, i) => (
          <span key={step} className={cn("h-0.5 rounded-sm", i <= at ? "bg-foreground" : "bg-trace-dim")} />
        ))}
      </div>
      <h1 tabIndex={-1} className="mt-5 text-xl">
        {title}
      </h1>
      {lead ? <div className="mt-1 text-muted-foreground">{lead}</div> : null}
      <div className="mt-5">{children}</div>
    </div>
  );
}
