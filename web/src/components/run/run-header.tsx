"use client";
import type { ReactNode } from "react";
import type { Pipeline, Run } from "@/api/types";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { NowLine, RunningBar } from "@/components/time/running-bar";
import { timeLeft } from "@/components/time/forecast";
import { LiveGlyph, StateGlyph, StateWord } from "@/components/state";
import { compared, overUsual } from "@/features/runs/compare";
import { branchOf, listed, titleOf, tookOf, triggerOf } from "@/features/runs/names";
import { tallyOf } from "@/features/runs/said";
import { sourceOf } from "@/features/runs/web-page";
import { useOverTime } from "@/lib/clock";
import { clock, duration, shortSha } from "@/lib/format";
import { askingOf, isFailure, isLive, lookOf } from "@/lib/states";
import { cn } from "@/lib/utils";
import { Outside } from "./outside";

/** Until the font has come another one stands in: at the same width the line wraps where it will. */
const MONO = "font-mono [font-size-adjust:ch-width_0.6]";

/** The head of a run: what it is, how it stands and how long it took. */
export function RunHeader({ run, pipeline, finished, notice }: { run: Run; /** Null until it is read. */ pipeline: Pipeline | null; finished: boolean; /** Takes the place of the sentence, which may no longer be true. */ notice?: ReactNode }) {
  const took = tookOf(run);
  const asking = askingOf(run.jobs);
  const live = !finished && run.started_ms !== null && !asking.length;
  const late = useOverTime((now) => (live && overUsual(now - run.queued_ms, run.usual_ms) !== null ? 1 : 0), live) === 1;
  const time =
    took !== null || live ? (
      <>
        <span className={cn("md:text-xl", late ? "text-warn" : live ? "text-live" : "text-foreground")}>{live ? <Elapsed since={run.queued_ms} /> : clock(took)}</span>
        {run.usual_ms !== null ? <span className="text-xs text-muted-foreground">usually {clock(run.usual_ms)}</span> : null}
      </>
    ) : null;
  return (
    <header className="relative isolate px-(--gutter) py-3">
      {live ? <RunFill run={run} pipeline={pipeline} /> : null}
      <div className="flex items-start gap-x-8">
        <div className="min-w-0 flex-1">
          <h1 title={run.subject ?? undefined} className="flex items-start gap-2.5 text-xl [overflow-wrap:anywhere]">
            <span className="flex h-7 shrink-0 items-center">
              {live ? <LiveGlyph state="running" since={run.queued_ms} usual={run.usual_ms} /> : <StateGlyph state={asking.length ? "approval" : run.state} />}
            </span>
            <span className="line-clamp-2 max-w-[90ch]">{titleOf(run)}</span>
          </h1>
          <p className="mt-1 flex items-baseline gap-4 text-muted-foreground md:pl-6">
            <span className="min-w-0 flex-1 text-pretty">
              {notice ? <span role="alert" className="text-warn">{notice}</span> : <Sentence run={run} pipeline={pipeline} finished={finished} took={took} />}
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

/** What is left at `now` in whole seconds, or -1 for what nobody knows. */
const secondsLeft = (run: Run, pipeline: Pipeline | null, now: number) => {
  const left = timeLeft(run, pipeline, Math.max(0, now - run.queued_ms));
  return left === null ? -1 : Math.round(left / 1000);
};

/** A live run's head is its own time axis: tinted up to now, and what is left of it is what is still planned. */
function RunFill({ run, pipeline }: { run: Run; pipeline: Pipeline | null }) {
  const since = run.queued_ms;
  // In whole seconds, so that the axis keeps still while the plan does.
  const span = useOverTime((now) => {
    const at = Math.max(0, now - since);
    const left = timeLeft(run, pipeline, at);
    return left ? Math.round((at + left) / 1000) : 0;
  });
  return (
    <span aria-hidden="true" className="absolute inset-0 -z-10 overflow-hidden">
      {/* The same elements at any time: the server drew them a moment earlier. */}
      <RunningBar since={since} span={span * 1000} className="bg-live-tint" />
      <span suppressHydrationWarning className={span ? undefined : "hidden"}>
        <NowLine since={since} span={span * 1000} />
      </span>
    </span>
  );
}

function Sentence({ run, pipeline, finished, took }: { run: Run; pipeline: Pipeline | null; finished: boolean; took: number | null }) {
  const asking = askingOf(run.jobs);
  if (asking.length)
    return (
      <>
        <StateWord state="approval" /> of {listed(asking.map(({ name }) => name))}
      </>
    );
  if (!finished) return run.started_ms === null ? <Queued run={run} /> : <Running run={run} pipeline={pipeline} />;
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

function Running({ run, pipeline }: { run: Run; pipeline: Pipeline | null }) {
  const { usual_ms: usual } = run;
  // Whole seconds, so that this text changes with the one beside it.
  const spent = useOverTime((now) => Math.round((now - run.queued_ms) / 1000)) * 1000;
  const left = useOverTime((now) => secondsLeft(run, pipeline, now));
  const over = overUsual(spent, usual);
  const now = run.jobs.filter(({ state }) => isLive(state)).map(({ name }) => name);
  const failed = run.jobs.filter(({ state }) => isFailure(state)).map(({ name }) => name);
  return (
    <span suppressHydrationWarning>
      <StateWord state={run.state} />
      <span suppressHydrationWarning className={left <= 0 && over ? "text-warn" : undefined}>
        {left > 0 ? `, about ${duration(left * 1000).replace(".0", "")} left.` : usual === null ? ". There is no usual time yet." : left < 0 && spent < usual ? "." : over ? `, ${duration(over)} longer than usual.` : ", about as long as usual."}
      </span>
      {failed.length ? <span className="text-fail"> {listed(failed)} failed.</span> : null}
      {now.length ? ` Now in ${listed(now)}.` : null}
    </span>
  );
}

/** Who and what. */
function Change({ run }: { run: Run }) {
  const branch = branchOf(run);
  const source = sourceOf(run);
  // A phone shows the way to the error first. The summary has the rest.
  const parts: [string, ReactNode][] = [];
  if (branch) parts.push(["branch", <span title={branch} className={cn(MONO, "[overflow-wrap:anywhere]")}><Outside href={source.branch}>{branch}</Outside></span>]);
  parts.push(["commit", <span title={run.sha} className={MONO}><Outside href={source.commit}>{shortSha(run.sha)}</Outside></span>]);
  if (run.author) parts.push(["author", run.author]);
  const trigger = triggerOf(run);
  if (trigger) parts.push(["trigger", <><Outside href={source.pull}>{trigger}</Outside>{run.actor?.display_name ? `, started by ${run.actor.display_name}` : null}</>]);
  parts.push(["when", <Ago ms={run.created_ms} />]);
  return (
    <p className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted-foreground max-md:h-5 max-md:flex-nowrap max-md:leading-5 md:pl-6">
      {parts.map(([key, part]) => (
        <span key={key} className={key === "branch" ? "min-w-0 max-md:truncate" : key === "commit" || key === "trigger" ? "max-md:hidden" : "max-md:shrink-0"}>
          {part}
        </span>
      ))}
    </p>
  );
}
