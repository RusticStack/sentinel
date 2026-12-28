import { useState } from "react";
import type { Job, Pipeline, Run } from "@/api/types";
import { LiveGlyph, StateGlyph } from "@/components/state";
import { Elapsed } from "@/components/time/elapsed";
import { barOf, noteOf } from "@/components/time/rows";
import { RunningBar } from "@/components/time/running-bar";
import { Link } from "@/components/ui/link";
import { overUsual } from "@/features/runs/compare";
import { slotsOf } from "@/features/runs/slots";
import { lastLines, type Tail } from "@/features/runs/tail";
import { useTail } from "@/features/runs/use-tail";
import { useOverTime } from "@/lib/clock";
import { clock } from "@/lib/format";
import { logHref } from "@/lib/routes";
import { isLive, lookOf, stateLabel, TONE } from "@/lib/states";
import { cn } from "@/lib/utils";

const LINES = 4;

/** What a run does now: at most two of its jobs, with the end of what they write. It keeps its height until the run is left. */
export function LiveJobs({ run, pipeline, tails }: { run: Run; pipeline: Pipeline | null; /** What the server has read of their logs, by attempt. */ tails: Record<string, Tail> }) {
  const [slots, setSlots] = useState(() => slotsOf(run.jobs, []));
  const next = slotsOf(run.jobs, slots);
  if (next.join() !== slots.join()) setSlots(next);
  return (
    <section aria-label="Now" className={cn("grid border-b", slots.length > 1 ? "md:grid-cols-2" : "")}>
      {next.map((id, i) => {
        const job = run.jobs.find((each) => each.id === id);
        return job ? <LiveJob key={i} job={job} run={run} pipeline={pipeline} given={job.attempt ? tails[job.attempt] : undefined} /> : null;
      })}
    </section>
  );
}

function LiveJob({ job, run, pipeline, given }: { job: Job; run: Run; pipeline: Pipeline | null; given: Tail | undefined }) {
  const live = isLive(job.state);
  const tail = useTail(job.attempt, live, given);
  const since = job.timestamps.leased_ms;
  const usual = job.usual_ms;
  const late = useOverTime((now) => (live && since !== null && overUsual(now - since, usual) !== null ? 1 : 0), live) === 1;
  const took = job.terminal && since !== null && job.timestamps.terminal_ms !== null ? job.timestamps.terminal_ms - since : null;
  const step = tail?.step != null ? pipeline?.jobs.find(({ name }) => name === job.name)?.steps[tail.step]?.id : undefined;
  const lines = tail ? lastLines(tail, LINES).filter((line, i, all) => line || all.length > 1) : [];
  const note = noteOf(job, barOf(job, run.queued_ms), run, pipeline);
  return (
    <div className="group relative min-w-0 px-(--gutter) pt-3 pb-3.5 transition-colors not-first:border-t has-[a]:hover:bg-muted/60 md:not-first:border-t-0 md:not-first:border-l">
      <div className="flex h-6 items-center gap-2">
        {live ? <LiveGlyph state={job.state} since={since} usual={usual} label /> : <StateGlyph state={job.state} label />}
        <h2 className="min-w-0 truncate font-medium" title={job.name}>
          {job.attempt ? (
            <Link href={logHref(run.id, job.attempt)} className="after:absolute after:inset-0">
              {job.name}
            </Link>
          ) : (
            job.name
          )}
        </h2>
        <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">{live ? (job.state === "running" ? step : job.state === "finalizing" ? "saves caches and artifacts" : "is being set up") : null}</span>
        <span className={cn("shrink-0 whitespace-nowrap", late ? "text-warn" : live ? "text-live" : TONE[lookOf(job.state)])}>
          {live && since !== null ? <Elapsed since={since} /> : job.terminal ? `${stateLabel(job.state)}${took === null ? "" : ` ${clock(took)}`}` : job.state === "blocked" ? null : stateLabel(job.state)}
        </span>
        {!job.terminal && usual !== null ? <span className="shrink-0 text-xs text-muted-foreground">usually {clock(usual)}</span> : null}
      </div>
      <div aria-hidden="true" className="relative mt-2 h-0.5 overflow-hidden rounded-sm bg-trace-dim/50">
        {live && since !== null ? usual !== null ? <RunningBar since={since} span={usual} className={late ? "bg-warn" : "bg-live"} /> : <span className="absolute inset-0 bg-live" /> : took !== null ? <span className={cn("absolute inset-0", job.state === "passed" ? "bg-trace" : job.state === "canceled" ? "hatch" : job.state === "infra_failed" ? "bg-warn" : "bg-fail")} /> : null}
      </div>
      {/* Four lines, whether there are any or not. */}
      <div className="mt-2.5 h-20 overflow-hidden font-mono text-xs leading-5 text-log">
        {lines.length ? (
          lines.map((line, i) => (
            <div key={i} className="truncate whitespace-pre">
              {line || " "}
            </div>
          ))
        ) : (
          <p className="font-sans text-muted-foreground">{note ?? (job.state === "queued" || job.state === "offered" ? "Waits for a worker" : tail || !job.attempt ? "Nothing written yet" : "")}</p>
        )}
      </div>
    </div>
  );
}
