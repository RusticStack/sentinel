"use client";
import { memo, type ReactNode } from "react";
import type { RunSummary } from "@/api/types";
import { LiveGlyph, StateGlyph } from "@/components/state";
import { ListRow } from "@/components/table/list-row";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { compared, overUsual } from "@/features/runs/compare";
import { branchOf, eventWords, titleOf, tookOf } from "@/features/runs/names";
import { useOverTime } from "@/lib/clock";
import { clock, exactly } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { isFailure } from "@/lib/states";
import { cn } from "@/lib/utils";
import { useZone } from "@/lib/zone";
import { isUnderWay, noteOf, restsOnApproval } from "./describe";

export function RunMark({ run, label }: { run: RunSummary; label?: boolean }) {
  if (restsOnApproval(run)) return <StateGlyph state="approval" label={label} />;
  return run.state === "active" ? <LiveGlyph state="active" since={run.queued_ms} usual={run.usual_ms} label={label} /> : <StateGlyph state={run.state} label={label} />;
}

/** How long it took, or has been going on. Amber once it is well past the usual. */
export function RunTime({ run, first, className }: { run: RunSummary; /** When the server read the page. */ first?: number; className?: string }) {
  const { state, queued_ms, usual_ms } = run;
  const rests = state === "pending" || restsOnApproval(run);
  const late = useOverTime((now) => (overUsual(now - queued_ms, usual_ms) ? 1 : 0), !rests && state === "active", first);
  const took = tookOf(run);
  if (isUnderWay(run)) {
    return (
      <span className={cn(rests ? "text-muted-foreground" : late ? "text-warn" : "text-live", className)}>
        <Elapsed since={queued_ms} />
        <span className="sr-only">{rests ? " waiting" : late ? " so far, longer than usual" : " so far"}</span>
      </span>
    );
  }
  return (
    <span className={cn((state === "passed" || state === "allowed_failure") && overUsual(took, usual_ms) ? "text-warn" : took === null ? "text-faint" : "", className)} title={compared(took, usual_ms) ?? undefined}>
      {clock(took)}
      {took === null ? <span className="sr-only"> not measured</span> : null}
    </span>
  );
}

const TONE: Record<string, string> = { failed: "text-fail", timed_out: "text-fail", infra_failed: "text-warn", allowed_failure: "text-warn" };

interface RunRowProps {
  run: RunSummary;
  /** When the server read the page. */
  first?: number;
  /** Rows of several repositories stand in this list, so each says which it is of. */
  mixed?: boolean;
  /** Why it does not start or go on, where the queue says so. */
  wait?: string;
  /** Every row failed, so that red on each reason would say nothing. */
  calm?: boolean;
  fresh?: boolean;
  children?: ReactNode;
}

/** A run wherever runs are listed. A press opens it, and one that failed opens at its error. */
export const RunRow = memo(function RunRow({ run, first, mixed, wait, calm, fresh, children }: RunRowProps) {
  const title = titleOf(run);
  const zone = useZone();
  const why = noteOf(run, wait);
  const branch = run.pr === null ? branchOf(run) : `PR #${run.pr}`;
  return (
    <ListRow
      data-run={run.id}
      href={runHref(run.id)}
      tip={[title, why, `Started ${exactly(run.created_ms, zone)}`].filter(Boolean).join("\n")}
      mark={<RunMark run={run} label />}
      title={title}
      line={
        <>
          {mixed ? `${run.repository.name} · ` : ""}#{run.number}
          {/* A phone has room for one of them, and the reason says more. */}
          <span className={why ? "max-sm:hidden" : ""}>
            {branch ? ` · ${branch}` : ""}
            {run.author ? ` · ${run.author}` : ""}
          </span>
          {!why && run.pr === null && run.trigger ? ` · ${eventWords(run.trigger)}` : null}
        </>
      }
      aside={why ? <span className={calm && isFailure(run.state) ? "text-foreground" : run.waits_for_approval ? "text-warn" : TONE[run.state]}>{why}</span> : null}
      end={
        <>
          <Ago ms={run.created_ms} />
          <RunTime run={run} first={first} />
        </>
      }
      fresh={fresh}
    >
      {children}
    </ListRow>
  );
});
