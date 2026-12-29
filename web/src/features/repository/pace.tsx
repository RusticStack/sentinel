import type { RepositorySummary } from "@/api/types";
import { Stems, StepLine } from "@/components/time/stems";
import { by } from "@/features/overview/by";
import { isSlower } from "@/features/overview/needs";
import { duration } from "@/lib/format";

/** Its last runs, its usual time, and where that is going. */
export function Pace({ of }: { of: RepositorySummary }) {
  const { results, days, usual_ms, change_ms } = of;
  if (!results.length) return null;
  const slower = isSlower(of);
  return (
    <div className="grid items-center gap-x-8 gap-y-3 border-b px-(--gutter) py-4 sm:grid-cols-[minmax(0,1fr)_10rem_auto]">
      <Stems results={results} />
      <StepLine days={days} slower={slower} className="max-sm:hidden" />
      <p className="text-xs whitespace-nowrap">
        {usual_ms === null ? <span className="text-muted-foreground">Usual time not known yet</span> : <>Usually {duration(usual_ms)}</>}
        {change_ms === null || Math.abs(change_ms) < 1000 ? null : <span className={`block ${slower ? "text-warn" : "text-faint"}`}>{by(change_ms)} on the week before</span>}
      </p>
    </div>
  );
}
