"use client";
import type { ReactNode } from "react";
import type { Run } from "@/api/types";
import { Ago, Elapsed, NowLine, RunningBar } from "@/components/time";
import { LiveGlyph, StateGlyph, StateWord } from "@/components/state";
import { compared, overUsual } from "@/features/runs/compare";
import { branchOf, listed, tallyOf, titleOf, tookOf, triggerOf } from "@/features/runs/names";
import { useOverTime } from "@/lib/clock";
import { clock, duration, shortSha } from "@/lib/format";
import { isFailure, isLive, lookOf } from "@/lib/states";
import { cn } from "@/lib/utils";

/** The head of a run: what it is, how it stands and how long it took. */
export function RunHeader({ run, finished, notice }: { run: Run; finished: boolean; /** Takes the place of the sentence, which may no longer be true. */ notice?: ReactNode }) {
  const took = tookOf(run);
  const live = !finished && run.started_ms !== null;
  const late = useOverTime((now) => (live && overUsual(now - run.queued_ms, run.usual_ms) !== null ? 1 : 0), live) === 1;
  const time =
    took !== null || live ? (
      <>
        <span className={cn("md:text-xl", late ? "text-warn" : live ? "text-live" : "text-foreground")}>{live ? <Elapsed since={run.queued_ms} /> : clock(took)}</span>
        {run.usual_ms !== null ? <span className="text-xs text-muted-foreground">usually {clock(run.usual_ms)}</span> : null}
      </>
    ) : null;
  return (
    <header className="relative isolate px-(--gutter) py-4">
      {live ? <RunFill since={run.queued_ms} usual={run.usual_ms} /> : null}
      <div className="flex items-start gap-x-8">
        <div className="min-w-0 flex-1">
          <h1 title={run.subject ?? undefined} className="flex items-start gap-2.5 text-xl [overflow-wrap:anywhere]">
            <span className="flex h-7 shrink-0 items-center">
              {live ? <LiveGlyph state="running" since={run.queued_ms} usual={run.usual_ms} /> : <StateGlyph state={run.state} />}
            </span>
            <span className="line-clamp-3 max-w-[64ch]">{titleOf(run)}</span>
          </h1>
          <p className="mt-1 flex items-baseline gap-4 text-muted-foreground md:pl-6">
            <span className="min-w-0 flex-1 text-pretty">
              {notice ? <span role="alert" className="text-warn">{notice}</span> : <Sentence run={run} finished={finished} took={took} />}
            </span>
            {time ? <span className="flex shrink-0 items-baseline gap-2 md:hidden">{time}</span> : null}
          </p>
          <Change run={run} />
        </div>
        {time ? <p className="flex shrink-0 items-baseline gap-3 max-md:hidden">{time}</p> : null}
      </div>
    </header>
  );
}

/** A live run's head is its own time axis: tinted up to now, and what is left of it is what usually remains. */
function RunFill({ since, usual }: { since: number; usual: number | null }) {
  const past = useOverTime((now) => (usual === null || now - since >= usual ? 1 : 0)) === 1;
  return (
    <span aria-hidden="true" className="absolute inset-0 -z-10 overflow-hidden">
      {past ? (
        <span className="absolute inset-0 bg-live-tint" />
      ) : (
        <>
          <RunningBar since={since} span={usual!} className="bg-live-tint" />
          <NowLine since={since} span={usual!} />
        </>
      )}
    </span>
  );
}

function Sentence({ run, finished, took }: { run: Run; finished: boolean; took: number | null }) {
  if (!finished) return run.started_ms === null ? <Queued run={run} /> : <Running run={run} />;
  const how = compared(took, run.usual_ms);
  switch (lookOf(run.state)) {
    case "passed":
      return (
        <>
          <StateWord state="passed" />
          {how ? `, ${how}` : null}
        </>
      );
    case "skipped":
      return (
        <>
          <StateWord state="skipped" />, none of its jobs had to run
        </>
      );
    default:
      return (
        <>
          <StateWord state={run.state} />
          {tallyOf(run.jobs)}
        </>
      );
  }
}

const Queued = ({ run }: { run: Run }) => (
  <>
    <StateWord state="queued" /> for <Elapsed since={run.queued_ms} words />
  </>
);

function Running({ run }: { run: Run }) {
  const { usual_ms: usual } = run;
  // Whole seconds, so that this text changes with the one beside it.
  const spent = useOverTime((now) => Math.round((now - run.queued_ms) / 1000)) * 1000;
  const over = overUsual(spent, usual);
  const now = run.jobs.filter(({ state }) => isLive(state)).map(({ name }) => name);
  const failed = run.jobs.filter(({ state }) => isFailure(state)).map(({ name }) => name);
  return (
    <span suppressHydrationWarning>
      <StateWord state={run.state} />
      {usual === null ? ". There is no usual time yet." : spent < usual ? `, about ${duration(usual - spent).replace(".0", "")} left.` : over ? <span className="text-warn" suppressHydrationWarning>{`, ${duration(over)} longer than usual.`}</span> : ", about as long as usual."}
      {failed.length ? <span className="text-fail"> {listed(failed)} failed.</span> : null}
      {now.length ? ` Now in ${listed(now)}.` : null}
    </span>
  );
}

/** Who and what, where there is no room for a rail that has it. */
function Change({ run }: { run: Run }) {
  const branch = branchOf(run);
  const parts: [string, ReactNode][] = [];
  if (run.author) parts.push(["author", run.author]);
  if (branch) parts.push(["branch", <span className="font-mono [overflow-wrap:anywhere]">{branch}</span>]);
  parts.push(["commit", <span title={run.sha} className="font-mono">{shortSha(run.sha)}</span>]);
  const trigger = triggerOf(run);
  if (trigger) parts.push(["trigger", run.actor?.display_name ? `${trigger}, started by ${run.actor.display_name}` : trigger]);
  parts.push(["when", <Ago ms={run.created_ms} />]);
  return (
    <p className="mt-2 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted-foreground md:pl-6 xl:hidden">
      {parts.map(([key, part]) => (
        <span key={key}>{part}</span>
      ))}
    </p>
  );
}
