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
      <aside className="grid min-w-0 grid-cols-1 content-start border-t max-xl:md:grid-cols-2 max-xl:md:*:border-t-0! max-xl:md:*:even:border-l xl:border-t-0 xl:border-l">{rail}</aside>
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
