"use client";
import { memo } from "react";
import type { RunSummary } from "@/api/types";
import { LiveGlyph, StateGlyph } from "@/components/state";
import { type Axis } from "@/components/time/axis";
import { Elapsed } from "@/components/time/elapsed";
import { lanesOf } from "@/components/time/lanes";
import { AxisGrid } from "@/components/time/ruler";
import { RunShape } from "@/components/time/run-shape";
import { Link } from "@/components/ui/link";
import { useOverTime } from "@/lib/clock";
import { clock, utc } from "@/lib/format";
import { useZone } from "@/lib/zone";
import { compared, overUsual } from "@/features/runs/compare";
import { titleOf, tookOf } from "@/features/runs/names";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { isFailure } from "@/lib/states";
import { COLUMNS } from "./columns";
import { isUnderWay, noteOf } from "./describe";
import { Origin } from "./origin";

export function RunMark({ run, label }: { run: RunSummary; label?: boolean }) {
  return run.state === "active" ? <LiveGlyph state="active" since={run.queued_ms} usual={run.usual_ms} label={label} /> : <StateGlyph state={run.state} label={label} />;
}

/** When it was started, as short as a column wants it: the heading above has the day. */
function Age({ ms, className }: { ms: number; className?: string }) {
  const minutes = useOverTime((now) => Math.floor((now - ms) / 60_000));
  const zone = useZone();
  const text = minutes < 1 ? "now" : minutes < 60 ? `${minutes} min` : minutes < 1440 ? `${Math.floor(minutes / 60)} h` : new Date(ms - zone * 60_000).toISOString().slice(11, 16);
  return (
    <time dateTime={new Date(ms).toISOString()} title={utc(ms)} className={className} suppressHydrationWarning>
      {text}
    </time>
  );
}

/** How long it took, or has been going on. Amber once it is well past the usual. */
export function RunTime({ run, first, className }: { run: RunSummary; /** When the server read the page. */ first?: number; className?: string }) {
  const { state, queued_ms, usual_ms } = run;
  const late = useOverTime((now) => (overUsual(now - queued_ms, usual_ms) ? 1 : 0), state === "active", first);
  const took = tookOf(run);
  if (isUnderWay(run)) {
    return (
      <span className={cn(state === "pending" ? "text-muted-foreground" : late ? "text-warn" : "text-live", className)}>
        <Elapsed since={queued_ms} />
        <span className="sr-only">{state === "pending" ? " waiting" : late ? " so far, longer than usual" : " so far"}</span>
      </span>
    );
  }
  return (
    <span className={cn(state === "passed" && overUsual(took, usual_ms) ? "text-warn" : took === null ? "text-faint" : "", className)} title={compared(took, usual_ms) ?? undefined}>
      {clock(took)}
      {took === null ? <span className="sr-only"> not measured</span> : null}
    </span>
  );
}

export const RunRow = memo(function RunRow({ run, wait, first, axis, selected, single, calm, fresh }: { run: RunSummary; wait: string | undefined; /** When the server read the page. */ first: number; axis: Axis; selected: boolean; /** Every row is of one repository, which then goes without saying. */ single: boolean; /** Every row failed, so that red on each reason would say nothing. */ calm: boolean; /** Came while the list was open. */ fresh: boolean }) {
  const title = titleOf(run);
  const note = noteOf(run, wait);
  const failed = isFailure(run.state);
  return (
    <li
      data-run={run.id}
      data-selected={selected || undefined}
      className={cn(
        "relative border-b hover:bg-muted has-[a:focus-visible]:bg-muted xl:data-selected:bg-accent",
        "xl:data-selected:before:absolute xl:data-selected:before:inset-y-0 xl:data-selected:before:left-0 xl:data-selected:before:w-0.5 xl:data-selected:before:bg-foreground",
        fresh && "arrive",
      )}
    >
      <div className={cn("grid min-h-10 grid-cols-[14px_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-0.5 px-(--gutter) py-2 lg:gap-x-4 lg:py-1.5", COLUMNS)}>
        <RunMark run={run} label />
        <Origin run={run} single={single} author className="max-lg:order-5 max-lg:col-start-2" />
        <span className="min-w-0">
          <Link href={runHref(run.id)} title={title} className="block truncate font-medium hover:underline focus-visible:outline-offset-1">
            {title}
          </Link>
          {note ? (
            <span className={cn("block truncate text-xs", failed && calm ? "" : failed ? (run.state === "infra_failed" ? "text-warn" : "text-fail") : "text-muted-foreground")} title={note}>
              {note}
            </span>
          ) : null}
        </span>
        <span className="relative flex items-center self-stretch max-lg:hidden">
          <AxisGrid {...axis} className="-inset-y-2! lg:-inset-y-1.5!" />
          {run.jobs && (isUnderWay(run) || run.jobs.some(([, , , start]) => start !== null)) ? <RunShape lanes={lanesOf(run.jobs)} axis={axis.axis} usual={run.usual_ms} since={isUnderWay(run) ? run.queued_ms : null} /> : null}
        </span>
        <RunTime run={run} first={first} className="text-right" />
        <Age ms={run.created_ms} className="text-right text-xs whitespace-nowrap text-faint max-lg:order-6 max-lg:col-start-3 xl:max-2xl:hidden" />
      </div>
    </li>
  );
});
