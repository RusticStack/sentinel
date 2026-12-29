import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const RAIL = "grid min-w-0 grid-cols-1 content-start border-t max-xl:-mt-px max-xl:md:grid-cols-2 max-xl:md:*:border-t-0! max-xl:md:*:even:border-l";

/** The page's content with its facts at the right, and under it in columns where there is no room beside. */
export function WithRail({ rail, children }: { rail: ReactNode; children: ReactNode }) {
  return (
    <div className="grid border-t xl:flex-1 xl:grid-cols-[minmax(0,1fr)_320px]">
      <div className="min-w-0">{children}</div>
      <aside className={cn(RAIL, "xl:border-t-0 xl:border-l")}>{rail}</aside>
    </div>
  );
}

/**
 * The overview: what needs somebody and what runs, its rail, and the repositories over the whole width under both. From
 * 1920 px on the three stand beside each other down to the end of the window, and the head over all of them.
 */
export function Board({ head, rail, below, children }: { head: ReactNode; rail: ReactNode; below: ReactNode; children: ReactNode }) {
  return (
    <div className={cn("grid border-t xl:grid-cols-[minmax(0,1fr)_340px] xl:grid-rows-[auto_1fr_auto] 2xl:grid-cols-[minmax(0,1fr)_440px] 3xl:min-h-[calc(100svh-4rem)] 3xl:grid-rows-[auto_1fr]", below ? "3xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_360px]" : "3xl:grid-cols-[minmax(0,1fr)_440px]")}>
      <div className="min-w-0 3xl:col-span-full">{head}</div>
      <div className="min-w-0 border-t xl:col-start-1">{children}</div>
      <aside className={cn(RAIL, "xl:col-start-2 xl:row-span-2 xl:row-start-1 xl:border-t-0 xl:border-l 3xl:row-span-1 3xl:row-start-2 3xl:border-t", below && "3xl:col-start-3")}>{rail}</aside>
      {below ? <div className="min-w-0 border-t xl:col-span-2 3xl:col-span-1 3xl:col-start-2 3xl:row-start-2 3xl:border-l">{below}</div> : null}
    </div>
  );
}
