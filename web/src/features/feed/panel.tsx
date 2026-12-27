"use client";
import type { RunSummary } from "@/api/types";
import { StateGlyph, StateWord } from "@/components/state";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { lanesOf } from "@/components/time/lanes";
import { RunShape } from "@/components/time/run-shape";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { cellOf, endOf } from "@/features/runs/failures.ts";
import { useOverTime } from "@/lib/clock";
import { branchOf, titleOf, tookOf } from "@/features/runs/names";
import { clock, count, counter } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { isFailure, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { endOfPath, errorHref, isUnderWay, noteOf } from "./describe";
import { RunMark } from "./row";

const MOST_JOBS = 9;
const MOST_NAME = 20;
const TINTS: Record<string, string> = { failed: "border-fail-line bg-fail-tint", timed_out: "border-fail-line bg-fail-tint", active: "bg-live-tint", passed: "bg-pass-tint" };

/** The answer without leaving the list. */
export function RunPanel({ run, wait, at, first }: { run: RunSummary; wait: string | undefined; /** The time of the last answer. */ at: number; /** When the server read the page. */ first: number }) {
  const { state, failure, usual_ms } = run;
  const error = errorHref(run);
  const note = noteOf(run, wait);
  const branch = branchOf(run);
  return (
    <aside aria-label="Selected run" className="sticky top-(--sticky-top) flex h-[calc(100svh-4rem)] flex-col overflow-y-auto overscroll-contain max-xl:hidden">
      <header className={cn("border-b px-(--gutter) pt-3.5 pb-4", TINTS[state])}>
        <p className="flex h-5 items-center gap-2 text-xs">
          <RunMark run={run} />
          <StateWord state={state} />
          <span className="ml-auto text-muted-foreground">
            <Length run={run} first={first} />
          </span>
        </p>
        <h2 className="mt-1.5 line-clamp-3 text-base text-pretty break-words">
          <Link href={runHref(run.id)} className="hover:underline">
            {titleOf(run)}
          </Link>
        </h2>
        <p className="mt-1 text-xs break-words text-muted-foreground">
          {run.repository.tenant}/{run.repository.name}
          {run.pr === null ? null : ` #${run.pr}`}
          {run.author ? `, ${run.author}` : null}, <Ago ms={run.created_ms} className="whitespace-nowrap" />
        </p>
        <p className="mt-0.5 flex gap-2 font-mono text-xs text-muted-foreground">
          {branch ? (
            <span className="min-w-0 truncate" title={branch}>
              {branch}
            </span>
          ) : null}
          <span className="shrink-0">{run.sha.slice(0, 7)}</span>
        </p>
      </header>
      <div className="flex flex-col gap-3 border-b px-(--gutter) py-4">
        {failure && state !== "infra_failed" ? <Why failure={failure} /> : note ? <p className={cn("text-pretty break-words", state === "infra_failed" ? "" : "text-muted-foreground")}>{note}</p> : null}
        <div className="flex gap-2">
          {error ? (
            <Link href={error} aria-keyshortcuts="E" className={buttonVariants({ variant: "primary", size: "sm" })}>
              Open the error
            </Link>
          ) : null}
          <Link href={runHref(run.id)} className={buttonVariants({ size: "sm" })}>
            Open run
          </Link>
        </div>
      </div>
      {run.jobs?.length ? <Jobs run={run} at={at} usual={usual_ms} /> : null}
    </aside>
  );
}

function Length({ run, first }: { run: RunSummary; first: number }) {
  const { state, queued_ms, usual_ms } = run;
  const left = useOverTime((now) => (usual_ms === null ? 0 : Math.round((queued_ms + usual_ms - now) / 1000)), state === "active", first);
  if (state === "pending") {
    return (
      <>
        for <Elapsed since={queued_ms} words />
      </>
    );
  }
  if (state === "active") {
    return (
      <>
        <Elapsed since={queued_ms} />
        {usual_ms === null ? ", no usual time yet" : left > 0 ? <span suppressHydrationWarning>, about {counter(left * 1000)} left</span> : `, usually ${clock(usual_ms)}`}
      </>
    );
  }
  const took = tookOf(run);
  if (took === null) return null;
  return (
    <>
      {clock(took)}
      {usual_ms === null ? null : `, usually ${clock(usual_ms)}`}
    </>
  );
}

function Why({ failure }: { failure: NonNullable<RunSummary["failure"]> }) {
  const { job, step, message, values, path, line, failed_jobs } = failure;
  const end = endOf(step);
  return (
    <div className="min-w-0">
      <p className="text-xs break-words text-muted-foreground">
        <span className="font-medium text-foreground">
          {job.name}
          {step ? `, ${step.id}` : ""}
        </span>
        {end ? `, ${end}` : ""}
        {failed_jobs > 1 ? `, and ${count(failed_jobs - 1, "more job")}` : ""}
      </p>
      {message ? <p className={cn("mt-1 line-clamp-6 font-medium text-pretty break-words whitespace-pre-line", message.length > 160 ? "text-sm" : "text-base")}>{message.trim()}</p> : null}
      {values.length || path ? (
        <div className="mt-2.5 rounded-md bg-well px-3 py-2 font-mono text-xs leading-5">
          {values.map(({ label, value }, i) => (
            <p key={i} className="flex gap-3">
              <span className="shrink-0 text-muted-foreground">{label}</span>
              <span className={cn("min-w-0 truncate", i ? "" : "text-fail")} title={value}>
                {value}
              </span>
            </p>
          ))}
          {path ? (
            <p className="truncate text-muted-foreground" title={line === null ? path : `${path}:${line}`}>
              {endOfPath(path, 34)}
              {line === null ? null : `:${line}`}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/** What tells a cell of a matrix from its neighbours stands at the end of its name. */
function shortName(name: string): string {
  const { group, values } = cellOf(name);
  if (!values || name.length <= MOST_NAME) return name;
  const parts = values.split(", ");
  let end = parts.pop()!;
  while (parts.length && group.length + end.length + parts.at(-1)!.length + 5 <= MOST_NAME) end = `${parts.pop()}, ${end}`;
  return `${group} … ${end}`;
}

const isOpen = (state: string) => ["running", "preparing", "finalizing", "leased"].includes(state);

function Jobs({ run, at, usual }: { run: RunSummary; at: number; usual: number | null }) {
  const all = run.jobs!;
  // Without room for all of them, the ones to look at.
  const failed = all.filter(([, state]) => isFailure(state));
  const pressing = [...failed, ...all.filter(([, state]) => isOpen(state))];
  const shown = all.length <= MOST_JOBS ? all : (pressing.length ? pressing : all).slice(0, MOST_JOBS);
  const live = isUnderWay(run);
  const spent = live ? at - run.queued_ms : 0;
  // A run past its usual time gets room to go on in.
  const axis = Math.max(tookOf(run) ?? 0, usual ?? 0, live && spent > (usual ?? 0) ? spent * 1.25 : 0, 1000);
  const lanes = lanesOf(shown);
  const rest = new Map<string, number>();
  for (const job of all) if (!shown.includes(job)) rest.set(stateLabel(job[1]).toLowerCase(), (rest.get(stateLabel(job[1]).toLowerCase()) ?? 0) + 1);
  return (
    <section aria-label="Jobs" className="px-(--gutter) py-3 text-xs">
      <ul>
        {shown.map(([name, state, , start, , end], i) => (
          <li key={name} className="flex min-h-7 items-center gap-2.5">
            <StateGlyph state={state} size={12} label={stateLabel(state)} />
            <span className="w-32 shrink-0 truncate" title={name}>
              {shortName(name)}
            </span>
            <span className="min-w-0 flex-1">{start === null ? null : <RunShape lanes={[lanes[i]!]} axis={axis} usual={null} since={live ? run.queued_ms : null} className="scale-y-200" />}</span>
            <span className="w-11 shrink-0 text-right text-faint">{start === null ? "—" : end === null ? live ? <Elapsed since={run.queued_ms + start} className="text-live" /> : "—" : clock(end - start)}</span>
          </li>
        ))}
      </ul>
      {rest.size ? <p className="pt-1.5 text-faint">And {[...rest].map(([word, n]) => `${n} ${word}`).join(", ")}</p> : null}
    </section>
  );
}
